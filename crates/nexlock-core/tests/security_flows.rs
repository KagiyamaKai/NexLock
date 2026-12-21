//! End-to-end tests for the local security services: registration and email
//! verification, login and lockout, MFA, PIN, password change, recovery, email
//! change, protection configuration and activity log export.

mod common;

use common::*;
use nexlock_core::database::models::*;
use nexlock_core::database::repositories as repo;
use nexlock_core::errors::AppError;
use nexlock_core::services::{
    account_service, authentication_service, email_verification_service, mfa_service,
    monitoring_service, notification_service, protection_service, recovery_service,
};
use nexlock_core::Core;

fn is_rate_limited(err: &AppError) -> bool {
    matches!(err, AppError::RateLimited(_))
}

// ---------------------------------------------------------------------------
// Registration + email verification
// ---------------------------------------------------------------------------

#[test]
fn registration_requires_email_verification_and_never_enables_mfa() {
    let (core, mailbox) = test_core();
    configure_email(&core);

    let res = email_verification_service::register(&core, "  Tester@Example.COM ", TEST_PASSWORD, TEST_PASSWORD)
        .expect("register");
    assert_eq!(res.email, TEST_EMAIL);
    assert!(res.email_sent);
    assert!(res.send_error.is_none());
    assert_eq!(mailbox.len(), 1);
    let mail = mailbox.last();
    assert_eq!(mail.to, TEST_EMAIL);
    assert!(mail.subject.contains("Verify"));
    // The email must never contain the password.
    assert!(!mail.text.contains(TEST_PASSWORD));

    // Registering again is rejected (single local account).
    assert!(email_verification_service::register(&core, "other@example.com", TEST_PASSWORD, TEST_PASSWORD).is_err());

    let boot = authentication_service::bootstrap(&core, "0.1.0").unwrap();
    assert!(boot.has_account);
    assert!(!boot.email_verified);
    assert!(!boot.mfa_enabled);

    // MFA enrollment is refused until the email address is verified.
    let uid = repo::get_user(&core.db.lock()).unwrap().unwrap().id;
    let err = mfa_service::begin_enrollment(&core, uid, &reauth_password(TEST_PASSWORD)).unwrap_err();
    assert!(matches!(err, AppError::Validation(_)), "unexpected: {err:?}");

    // Wrong code is rejected and counted.
    let wrong = if mailbox.last_code() == "000000" { "111111" } else { "000000" };
    let err = email_verification_service::verify_email(&core, wrong).unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)), "unexpected: {err:?}");

    // Correct code verifies the address.
    let verified = email_verification_service::verify_email(&core, &mailbox.last_code()).expect("verify");
    assert!(verified.verified);
    assert_eq!(verified.email, TEST_EMAIL);
    let boot = authentication_service::bootstrap(&core, "0.1.0").unwrap();
    assert!(boot.email_verified);
    assert!(!boot.mfa_enabled, "email verification must never enable MFA");
    assert!(!boot.pin_enabled);
    assert!(!boot.hello_enabled);
    // Verification sends a confirmation notice.
    assert!(mailbox.all().iter().any(|m| m.subject.contains("verified")));
}

#[test]
fn verification_link_works_and_is_single_use() {
    let (core, mailbox) = test_core();
    configure_email(&core);
    email_verification_service::register(&core, TEST_EMAIL, TEST_PASSWORD, TEST_PASSWORD).unwrap();
    let token = mailbox.last_link_token();
    let res = email_verification_service::verify_email_link(&core, &token).expect("link verify");
    assert!(res.verified);
    // Re-using the link after verification reports already verified (idempotent, no error).
    let again = email_verification_service::verify_email_link(&core, &token).unwrap();
    assert!(again.verified);
    // A bogus token is rejected.
    assert!(email_verification_service::verify_email_link(&core, &"0".repeat(64)).is_err());
}

#[test]
fn resend_respects_cooldown() {
    let (core, mailbox) = test_core();
    configure_email(&core);
    email_verification_service::register(&core, TEST_EMAIL, TEST_PASSWORD, TEST_PASSWORD).unwrap();
    // Default cooldown is 60 seconds.
    let err = email_verification_service::resend_verification(&core).unwrap_err();
    assert!(is_rate_limited(&err), "unexpected: {err:?}");
    // With the cooldown elapsed (simulated), a new code is issued.
    clear_resend_cooldown(&core);
    let before = mailbox.len();
    let res = email_verification_service::resend_verification(&core).expect("resend");
    assert!(res.email_sent);
    assert_eq!(mailbox.len(), before + 1);
    // The newest code verifies the account.
    let code = mailbox.last_code();
    assert!(email_verification_service::verify_email(&core, &code).unwrap().verified);
}

#[test]
fn registration_failure_when_email_cannot_be_sent_is_reported() {
    // No SMTP configured and no sink failure: email_sent = false with an error.
    let (mut core, _mailbox) = test_core();
    configure_email(&core);
    core.email_sink = Some(std::sync::Arc::new(|_, _, _, _| {
        Err(AppError::Email("simulated SMTP outage".into()))
    }));
    let res = email_verification_service::register(&core, TEST_EMAIL, TEST_PASSWORD, TEST_PASSWORD).unwrap();
    assert!(!res.email_sent);
    assert!(res.send_error.unwrap().contains("simulated"));
}

// ---------------------------------------------------------------------------
// Login, lockout, sessions
// ---------------------------------------------------------------------------

#[test]
fn login_creates_sliding_session_and_lockout_persists() {
    let (core, _mailbox, _uid) = verified_account();

    let login = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "Test PC").unwrap();
    assert!(!login.session_token.is_empty());
    assert!(login.email_verified);
    let (session, user) = authentication_service::validate_session(&core, &login.session_token)
        .unwrap()
        .expect("session valid");
    assert_eq!(user.email, TEST_EMAIL);
    assert!(session.active);
    assert!(authentication_service::validate_session(&core, "bogus-token").unwrap().is_none());

    // Four wrong passwords: still allowed, attempts decrease (4, 3, 2, 1).
    for i in 0..4 {
        let err = authentication_service::login(&core, "password", "wrong-password-1!", None, "test", "Test PC")
            .unwrap_err();
        assert!(matches!(err, AppError::Unauthorized(_)), "unexpected: {err:?}");
        assert_eq!(authentication_service::primary_lockout(&core).attempts_remaining, 4 - i);
    }
    // Fifth failure locks the account.
    let err = authentication_service::login(&core, "password", "wrong-password-1!", None, "test", "Test PC")
        .unwrap_err();
    assert!(is_rate_limited(&err), "expected lockout, got {err:?}");
    let st = authentication_service::primary_lockout(&core);
    assert!(st.locked);
    assert!(st.seconds_remaining > 0);

    // Even the correct password is refused while locked out.
    let err = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "Test PC").unwrap_err();
    assert!(is_rate_limited(&err));

    // The lockout is persisted in SQLite (new core handle over same DB state is
    // not possible with :memory:, so assert via the attempts table).
    let conn = core.db.lock();
    let failures: i64 = conn
        .query_row("SELECT COUNT(*) FROM authentication_attempts WHERE success = 0", [], |r| r.get(0))
        .unwrap();
    assert_eq!(failures, 5);
    let locked_events: i64 = conn
        .query_row("SELECT COUNT(*) FROM security_events WHERE event_type = 'auth_locked_out'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(locked_events, 1);
}

#[test]
fn logout_revokes_session() {
    let (core, _mailbox, _uid) = verified_account();
    let login = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "Test PC").unwrap();
    authentication_service::revoke_session_by_token(&core, &login.session_token).unwrap();
    assert!(authentication_service::validate_session(&core, &login.session_token).unwrap().is_none());
}

// ---------------------------------------------------------------------------
// PIN
// ---------------------------------------------------------------------------

#[test]
fn pin_setup_unlock_and_removal() {
    let (core, _mailbox, uid) = verified_account();

    // Bad PIN format is rejected.
    let err = account_service::set_pin(
        &core,
        uid,
        &PinSetupInput {
            current_credential: TEST_PASSWORD.into(),
            current_method: Some("password".into()),
            totp: None,
            new_pin: "12ab".into(),
            confirm_pin: "12ab".into(),
        },
    )
    .unwrap_err();
    assert!(matches!(err, AppError::Validation(_)));

    // Wrong current credential is rejected.
    let err = account_service::set_pin(
        &core,
        uid,
        &PinSetupInput {
            current_credential: "nope-nope-1!".into(),
            current_method: Some("password".into()),
            totp: None,
            new_pin: "482913".into(),
            confirm_pin: "482913".into(),
        },
    )
    .unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_) | AppError::RateLimited(_)));

    // Set PIN.
    account_service::set_pin(
        &core,
        uid,
        &PinSetupInput {
            current_credential: TEST_PASSWORD.into(),
            current_method: Some("password".into()),
            totp: None,
            new_pin: "482913".into(),
            confirm_pin: "482913".into(),
        },
    )
    .expect("set pin");
    let boot = authentication_service::bootstrap(&core, "0.1.0").unwrap();
    assert!(boot.pin_enabled);

    // Unlock with PIN.
    let login = authentication_service::login(&core, "pin", "482913", None, "test", "Test PC").expect("pin login");
    assert!(login.email_verified);

    // Wrong PIN fails.
    let err = authentication_service::login(&core, "pin", "000000", None, "test", "Test PC").unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)));

    // Removing the PIN requires the master password, not the PIN.
    let err = account_service::remove_pin(
        &core,
        uid,
        &ReauthInput {
            method: "pin".into(),
            credential: "482913".into(),
            totp: None,
        },
    )
    .unwrap_err();
    assert!(matches!(err, AppError::Validation(_)));

    account_service::remove_pin(&core, uid, &reauth_password(TEST_PASSWORD)).expect("remove pin");
    let boot = authentication_service::bootstrap(&core, "0.1.0").unwrap();
    assert!(!boot.pin_enabled);
    let err = authentication_service::login(&core, "pin", "482913", None, "test", "Test PC").unwrap_err();
    assert!(matches!(err, AppError::Validation(_)));
}

// ---------------------------------------------------------------------------
// Google Authenticator (TOTP)
// ---------------------------------------------------------------------------

#[test]
fn mfa_enrollment_confirm_login_and_disable() {
    let (core, _mailbox, uid) = verified_account();
    let (secret, codes) = enable_mfa(&core, uid);
    assert_eq!(codes.len(), 10);
    let status = mfa_service::status(&core, uid).unwrap();
    assert!(status.enabled);
    assert_eq!(status.remaining_recovery_codes, 10);
    assert_eq!(status.total_recovery_codes, 10);
    assert!(!status.pending_enrollment);

    // Every code is unique and formatted XXXX-XXXX-XXXX.
    let unique: std::collections::HashSet<_> = codes.iter().collect();
    assert_eq!(unique.len(), 10);
    for c in &codes {
        assert_eq!(c.len(), 14);
        assert_eq!(c.matches('-').count(), 2);
    }

    // A second enrollment is refused while enabled.
    let err = mfa_service::begin_enrollment(&core, uid, &reauth_password(TEST_PASSWORD)).unwrap_err();
    assert!(matches!(err, AppError::Validation(_)));

    // Normal unlock does not require TOTP by default.
    assert!(authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "Test PC").is_ok());

    // Requiring MFA for unlock makes login demand a TOTP code.
    {
        let conn = core.db.lock();
        repo::set_bool(&conn, "require_mfa_for_unlock", true).unwrap();
    }
    let err = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "Test PC").unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)), "unexpected: {err:?}");
    // The code used at confirmation is already consumed (replay protection).
    let replay = totp_code(&secret, 0);
    let err = authentication_service::login(&core, "password", TEST_PASSWORD, Some(&replay), "test", "Test PC").unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_) | AppError::RateLimited(_)), "unexpected: {err:?}");
    // A fresh code (next accepted step) completes the unlock.
    let fresh = totp_fresh(&core, uid, &secret);
    let login = authentication_service::login(&core, "password", TEST_PASSWORD, Some(&fresh), "test", "Test PC")
        .expect("login with totp");
    assert!(login.mfa_enabled);

    // Disabling MFA requires the TOTP code; primary auth alone is not enough.
    let err = mfa_service::disable_mfa(&core, uid, &reauth_password(TEST_PASSWORD)).unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)), "unexpected: {err:?}");
    // A wrong code is rejected.
    let wrong = if totp_fresh(&core, uid, &secret) == "000000" { "111111" } else { "000000" };
    let err = mfa_service::disable_mfa(
        &core,
        uid,
        &ReauthInput {
            method: "password".into(),
            credential: TEST_PASSWORD.into(),
            totp: Some(wrong.into()),
        },
    )
    .unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_) | AppError::RateLimited(_)));
    // Correct code disables MFA and invalidates recovery codes.
    mfa_service::disable_mfa(
        &core,
        uid,
        &ReauthInput {
            method: "password".into(),
            credential: TEST_PASSWORD.into(),
            totp: Some(totp_fresh(&core, uid, &secret)),
        },
    )
    .expect("disable mfa");
    let status = mfa_service::status(&core, uid).unwrap();
    assert!(!status.enabled);
    assert_eq!(status.remaining_recovery_codes, 0);
}

#[test]
fn mfa_replace_authenticator_and_regenerate_recovery_codes() {
    let (core, _mailbox, uid) = verified_account();
    let (old_secret, old_codes) = enable_mfa(&core, uid);

    // Replacing requires the current authenticator code.
    let err = mfa_service::begin_replace(&core, uid, &reauth_password(TEST_PASSWORD)).unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)));
    let enrollment = mfa_service::begin_replace(
        &core,
        uid,
        &ReauthInput {
            method: "password".into(),
            credential: TEST_PASSWORD.into(),
            totp: Some(totp_code(&old_secret, 1)),
        },
    )
    .expect("begin replace");
    assert_ne!(enrollment.secret, old_secret);
    let confirmed = mfa_service::confirm_enrollment(&core, uid, &totp_code(&enrollment.secret, 0)).unwrap();
    assert!(confirmed.replaced);
    assert!(confirmed.recovery_codes.is_none(), "replace must not re-issue codes");

    // Old authenticator no longer works; the new one does.
    let old_code = totp_fresh(&core, uid, &old_secret);
    let err = mfa_service::verify_totp(&core, uid, &old_code, "test").unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)), "unexpected: {err:?}");
    let new_code = totp_fresh(&core, uid, &enrollment.secret);
    mfa_service::verify_totp(&core, uid, &new_code, "test").expect("new secret works");

    // Regenerating recovery codes requires TOTP.
    let err = mfa_service::regenerate_recovery_codes(&core, uid, &reauth_password(TEST_PASSWORD)).unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)));
    let regenerated = mfa_service::regenerate_recovery_codes(
        &core,
        uid,
        &ReauthInput {
            method: "password".into(),
            credential: TEST_PASSWORD.into(),
            totp: Some(totp_fresh(&core, uid, &enrollment.secret)),
        },
    )
    .expect("regenerate");
    assert_eq!(regenerated.codes.len(), 10);
    // Old recovery codes are invalid, new ones work exactly once.
    let err = mfa_service::use_recovery_code(&core, uid, &old_codes[0]).unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)));
    mfa_service::use_recovery_code(&core, uid, &regenerated.codes[0]).expect("new recovery code");
    let err = mfa_service::use_recovery_code(&core, uid, &regenerated.codes[0]).unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)));
    let status = mfa_service::status(&core, uid).unwrap();
    assert!(status.enabled, "using a recovery code must not disable MFA");
    assert_eq!(status.remaining_recovery_codes, 9);
    assert!(!mfa_service::recovery_code_history(&core, uid).unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Password change
// ---------------------------------------------------------------------------

#[test]
fn password_change_requires_totp_when_mfa_enabled_and_revokes_other_sessions() {
    let (core, _mailbox, uid) = verified_account();
    let (secret, _codes) = enable_mfa(&core, uid);

    let login1 = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC 1").unwrap();
    let login2 = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC 2").unwrap();
    let session1 = authentication_service::validate_session(&core, &login1.session_token).unwrap().unwrap().0;

    // Without TOTP: rejected, password unchanged.
    let err = account_service::change_password(
        &core,
        uid,
        Some(session1.id),
        &PasswordChangeInput {
            current_password: TEST_PASSWORD.into(),
            new_password: SECOND_PASSWORD.into(),
            confirm_password: SECOND_PASSWORD.into(),
            totp: None,
        },
    )
    .unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)), "unexpected: {err:?}");

    // Weak new password is rejected (after TOTP is verified? validation runs first).
    let err = account_service::change_password(
        &core,
        uid,
        Some(session1.id),
        &PasswordChangeInput {
            current_password: TEST_PASSWORD.into(),
            new_password: "password123".into(),
            confirm_password: "password123".into(),
            totp: None,
        },
    )
    .unwrap_err();
    assert!(matches!(err, AppError::Validation(_)));

    // With a valid TOTP code the change succeeds.
    account_service::change_password(
        &core,
        uid,
        Some(session1.id),
        &PasswordChangeInput {
            current_password: TEST_PASSWORD.into(),
            new_password: SECOND_PASSWORD.into(),
            confirm_password: SECOND_PASSWORD.into(),
            totp: Some(totp_code(&secret, 1)),
        },
    )
    .expect("change password");

    // The current session survives; the other session is revoked.
    assert!(authentication_service::validate_session(&core, &login1.session_token).unwrap().is_some());
    assert!(authentication_service::validate_session(&core, &login2.session_token).unwrap().is_none());

    // Old password no longer works; the new one does; MFA is still enabled.
    assert!(authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").is_err());
    let login = authentication_service::login(&core, "password", SECOND_PASSWORD, None, "test", "PC").unwrap();
    assert!(login.mfa_enabled);
}

#[test]
fn password_change_without_mfa_needs_only_current_password() {
    let (core, _mailbox, uid) = verified_account();
    let login = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").unwrap();
    let session = authentication_service::validate_session(&core, &login.session_token).unwrap().unwrap().0;
    // Wrong current password fails.
    let err = account_service::change_password(
        &core,
        uid,
        Some(session.id),
        &PasswordChangeInput {
            current_password: "Definitely-Wrong-9!".into(),
            new_password: SECOND_PASSWORD.into(),
            confirm_password: SECOND_PASSWORD.into(),
            totp: None,
        },
    )
    .unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)));
    account_service::change_password(
        &core,
        uid,
        Some(session.id),
        &PasswordChangeInput {
            current_password: TEST_PASSWORD.into(),
            new_password: SECOND_PASSWORD.into(),
            confirm_password: SECOND_PASSWORD.into(),
            totp: None,
        },
    )
    .expect("change password");
    assert!(authentication_service::login(&core, "password", SECOND_PASSWORD, None, "test", "PC").is_ok());
}

// ---------------------------------------------------------------------------
// Password recovery
// ---------------------------------------------------------------------------

#[test]
fn recovery_with_totp_resets_password_revokes_sessions_and_keeps_mfa() {
    let (core, mailbox, uid) = verified_account();
    let (secret, _codes) = enable_mfa(&core, uid);
    let login = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").unwrap();
    let token_before = login.session_token.clone();

    mailbox.clear();
    let start = recovery_service::start(&core, TEST_EMAIL).expect("start recovery");
    assert!(start.mfa_enabled);
    let mail = mailbox.last();
    assert_eq!(mail.to, TEST_EMAIL);
    assert!(mail.subject.contains("recovery"));
    let email_code = mailbox.last_code();

    // Wrong email code fails.
    let wrong = if email_code == "000000" { "111111" } else { "000000" };
    let err = recovery_service::verify_email_code(&core, TEST_EMAIL, wrong).unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)));

    // Correct email code yields a flow token; the emailed link token is rotated out.
    let flow = recovery_service::verify_email_code(&core, TEST_EMAIL, &email_code).expect("email code");
    assert!(flow.mfa_enabled);
    let link_token = mailbox.last_link_token();
    assert!(recovery_service::verify_email_link(&core, &link_token).is_err(), "old link must be invalidated");
    let info = recovery_service::inspect_flow(&core, &flow.flow_token).unwrap();
    assert!(info.email_verified);
    assert!(!info.mfa_verified);
    assert!(!info.expired);

    // Completing without MFA verification is refused: email alone cannot reset the password.
    let err = recovery_service::complete(&core, &flow.flow_token, SECOND_PASSWORD, SECOND_PASSWORD).unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)));

    // TOTP verification marks the flow MFA-verified.
    let info = recovery_service::verify_mfa_totp(&core, &flow.flow_token, &totp_code(&secret, 1)).expect("totp");
    assert!(info.mfa_verified);
    // Weak password rejected.
    let err = recovery_service::complete(&core, &flow.flow_token, "short", "short").unwrap_err();
    assert!(matches!(err, AppError::Validation(_)));
    // Complete.
    recovery_service::complete(&core, &flow.flow_token, SECOND_PASSWORD, SECOND_PASSWORD).expect("complete");
    // Flow token cannot be reused.
    assert!(recovery_service::complete(&core, &flow.flow_token, SECOND_PASSWORD, SECOND_PASSWORD).is_err());

    // All sessions revoked; old password dead; new password works; MFA still enabled.
    assert!(authentication_service::validate_session(&core, &token_before).unwrap().is_none());
    assert!(authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").is_err());
    let login = authentication_service::login(&core, "password", SECOND_PASSWORD, None, "test", "PC").unwrap();
    assert!(login.mfa_enabled, "recovery must not disable MFA");
    let status = mfa_service::status(&core, uid).unwrap();
    assert!(status.enabled);
    assert_eq!(status.remaining_recovery_codes, 10);
    assert!(mailbox.all().iter().any(|m| m.subject.contains("Password reset completed")));
}

#[test]
fn recovery_with_recovery_code_consumes_code_and_keeps_mfa() {
    let (core, mailbox, uid) = verified_account();
    let (_secret, codes) = enable_mfa(&core, uid);
    mailbox.clear();
    recovery_service::start(&core, TEST_EMAIL).expect("start");
    let email_code = mailbox.last_code();
    let flow = recovery_service::verify_email_code(&core, TEST_EMAIL, &email_code).expect("email code");
    let info = recovery_service::verify_mfa_recovery_code(&core, &flow.flow_token, &codes[3]).expect("recovery code");
    assert!(info.mfa_verified);
    recovery_service::complete(&core, &flow.flow_token, SECOND_PASSWORD, SECOND_PASSWORD).expect("complete");
    let status = mfa_service::status(&core, uid).unwrap();
    assert!(status.enabled);
    assert_eq!(status.remaining_recovery_codes, 9);
    assert!(authentication_service::login(&core, "password", SECOND_PASSWORD, None, "test", "PC").is_ok());
}

#[test]
fn recovery_link_flow_and_unknown_email() {
    let (core, mailbox, uid) = verified_account();
    let _ = uid;
    // Unknown email is rejected without revealing whether an account exists beyond a generic message.
    let err = recovery_service::start(&core, "nobody@example.com").unwrap_err();
    assert!(matches!(err, AppError::Validation(_)));
    mailbox.clear();
    recovery_service::start(&core, TEST_EMAIL).expect("start");
    let link_token = mailbox.last_link_token();
    let flow = recovery_service::verify_email_link(&core, &link_token).expect("link");
    assert!(!flow.mfa_enabled);
    // Without MFA the new password can be set directly.
    recovery_service::complete(&core, &flow.flow_token, SECOND_PASSWORD, SECOND_PASSWORD).expect("complete");
    assert!(authentication_service::login(&core, "password", SECOND_PASSWORD, None, "test", "PC").is_ok());
}

#[test]
fn recovery_requires_smtp_configuration() {
    let (core, _mailbox, _uid) = verified_account();
    {
        let conn = core.db.lock();
        for key in ["smtp_host", "smtp_username", "smtp_password_enc", "smtp_sender_email"] {
            repo::delete_raw(&conn, key).unwrap();
        }
    }
    let err = recovery_service::start(&core, TEST_EMAIL).unwrap_err();
    assert!(matches!(err, AppError::Email(_)), "unexpected: {err:?}");
}

// ---------------------------------------------------------------------------
// Change registered email
// ---------------------------------------------------------------------------

#[test]
fn change_email_requires_totp_and_new_address_verification() {
    let (core, mailbox, uid) = verified_account();
    let (secret, _codes) = enable_mfa(&core, uid);
    let new_email = "new.tester@example.com";

    // Without TOTP: refused.
    let err = email_verification_service::begin_email_change(&core, uid, &reauth_password(TEST_PASSWORD), new_email)
        .unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)));

    // With TOTP: code goes to the NEW address only.
    mailbox.clear();
    let started = email_verification_service::begin_email_change(
        &core,
        uid,
        &ReauthInput {
            method: "password".into(),
            credential: TEST_PASSWORD.into(),
            totp: Some(totp_code(&secret, 1)),
        },
        new_email,
    )
    .expect("begin change");
    assert!(started.email_sent);
    assert_eq!(started.new_email, new_email);
    let mail = mailbox.last();
    assert_eq!(mail.to, new_email);
    let boot = authentication_service::bootstrap(&core, "0.1.0").unwrap();
    assert_eq!(boot.pending_email.as_deref(), Some(new_email));
    assert_eq!(boot.email.as_deref(), Some(TEST_EMAIL), "old email stays active until verified");

    // Wrong code rejected.
    let code = mailbox.last_code();
    let wrong = if code == "000000" { "111111" } else { "000000" };
    assert!(email_verification_service::verify_email_change_code(&core, uid, wrong).is_err());

    // Correct code switches the registered address and notifies both addresses.
    let verified = email_verification_service::verify_email_change_code(&core, uid, &code).expect("verify change");
    assert_eq!(verified.email, new_email);
    assert!(verified.verified);
    let user = repo::get_user_by_id(&core.db.lock(), uid).unwrap().unwrap();
    assert_eq!(user.email, new_email);
    assert!(user.email_verified);
    let all = mailbox.all();
    assert!(all.iter().any(|m| m.to == new_email && m.subject.contains("New email address confirmed")));
    assert!(all.iter().any(|m| m.to == TEST_EMAIL && m.subject.contains("Email address changed")));
    assert!(authentication_service::bootstrap(&core, "0.1.0").unwrap().pending_email.is_none());
    assert!(email_verification_service::verify_email_change_code(&core, uid, &code).is_err());
}

#[test]
fn change_email_cancel_and_link() {
    let (core, mailbox, uid) = verified_account();
    let new_email = "another@example.com";
    mailbox.clear();
    email_verification_service::begin_email_change(&core, uid, &reauth_password(TEST_PASSWORD), new_email).unwrap();
    email_verification_service::cancel_email_change(&core, uid).unwrap();
    assert!(repo::latest_email_change(&core.db.lock(), uid).unwrap().is_none());

    // Link flow.
    email_verification_service::begin_email_change(&core, uid, &reauth_password(TEST_PASSWORD), new_email).unwrap();
    let token = mailbox.last_link_token();
    let res = email_verification_service::verify_email_change_link(&core, &token).expect("link change");
    assert_eq!(res.email, new_email);
    assert_eq!(repo::get_user_by_id(&core.db.lock(), uid).unwrap().unwrap().email, new_email);
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

#[test]
fn security_settings_require_reauth_but_appearance_does_not() {
    let (core, _mailbox, uid) = verified_account();
    let mut s = account_service::get_settings(&core);

    // Appearance change: no re-auth required.
    s.theme = "dark".into();
    let saved = account_service::update_settings(&core, uid, &s, None).expect("theme change");
    assert_eq!(saved.theme, "dark");

    // Security change without re-auth: refused.
    s.failed_attempt_limit = 7;
    let err = account_service::update_settings(&core, uid, &s, None).unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)));
    assert_eq!(account_service::get_settings(&core).failed_attempt_limit, 5);

    // Security change with re-auth: saved and clamped.
    let saved = account_service::update_settings(&core, uid, &s, Some(&reauth_password(TEST_PASSWORD))).expect("save");
    assert_eq!(saved.failed_attempt_limit, 7);
    assert_eq!(account_service::get_settings(&core).failed_attempt_limit, 7);

    // Out-of-range values are clamped.
    let mut wild = saved.clone();
    wild.failed_attempt_limit = 999;
    wild.session_timeout_minutes = 1;
    let saved = account_service::update_settings(&core, uid, &wild, Some(&reauth_password(TEST_PASSWORD))).unwrap();
    assert_eq!(saved.failed_attempt_limit, 20);
    assert_eq!(saved.session_timeout_minutes, 5);

    // Requiring MFA for unlock without MFA enabled is rejected.
    let mut req = saved.clone();
    req.require_mfa_for_unlock = true;
    let err = account_service::update_settings(&core, uid, &req, Some(&reauth_password(TEST_PASSWORD))).unwrap_err();
    assert!(matches!(err, AppError::Validation(_)));

    // Public theme can be changed before sign-in.
    let public = account_service::set_public_theme(&core, "light", None).expect("public theme");
    assert_eq!(public.theme, "light");
    assert!(account_service::set_public_theme(&core, "neon", None).is_err());
}

// ---------------------------------------------------------------------------
// Protected applications, rules, profiles
// ---------------------------------------------------------------------------

fn sample_exe(dir: &std::path::Path) -> String {
    let src = std::env::current_exe().expect("current test exe");
    let dest = dir.join("sample-player.exe");
    std::fs::copy(&src, &dest).expect("copy test exe");
    dest.to_string_lossy().to_string()
}

#[test]
fn protected_apps_rules_profiles_and_pause() {
    let (core, _mailbox, uid) = verified_account();
    let dir = tempfile::tempdir().unwrap();
    let exe = sample_exe(dir.path());

    // Add application.
    let app = protection_service::add_app(
        &core,
        uid,
        &AddAppInput {
            exe_path: exe.clone(),
            name: Some("Sample Player".into()),
            category: Some("Utilities".into()),
            source: Some("manual".into()),
            publisher: None,
        },
    )
    .expect("add app");
    assert_eq!(app.name, "Sample Player");
    assert_eq!(app.category, "Utilities");
    assert!(app.enabled);
    assert_eq!(app.exe_name, "sample-player.exe");
    let rule = app.rule.expect("default rule created");
    assert!(rule.require_auth_on_launch);
    assert!(rule.lock_after_inactivity_minutes.is_none());

    // Duplicate and invalid paths are rejected.
    let dup = AddAppInput {
        exe_path: exe.clone(),
        name: None,
        category: None,
        source: None,
        publisher: None,
    };
    assert!(protection_service::add_app(&core, uid, &dup).is_err());
    let missing = AddAppInput {
        exe_path: dir.path().join("missing.exe").to_string_lossy().to_string(),
        name: None,
        category: None,
        source: None,
        publisher: None,
    };
    assert!(protection_service::add_app(&core, uid, &missing).is_err());

    let apps = protection_service::list_apps(&core, None).unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].id, app.id);

    // Rules: validation and saving with re-auth.
    let bad_rule = RuleInput {
        require_auth_on_launch: true,
        require_auth_after_startup: false,
        lock_after_inactivity_minutes: Some(0),
        lock_after_timeout_minutes: None,
        schedule: None,
        custom_rules: None,
    };
    assert!(protection_service::save_rule(&core, uid, app.id, rule.profile_id, &bad_rule, &reauth_password(TEST_PASSWORD)).is_err());
    let bad_schedule = RuleInput {
        require_auth_on_launch: true,
        require_auth_after_startup: false,
        lock_after_inactivity_minutes: None,
        lock_after_timeout_minutes: None,
        schedule: Some("{\"days\":[9]}".into()),
        custom_rules: None,
    };
    assert!(protection_service::save_rule(&core, uid, app.id, rule.profile_id, &bad_schedule, &reauth_password(TEST_PASSWORD)).is_err());

    let good_rule = RuleInput {
        require_auth_on_launch: true,
        require_auth_after_startup: true,
        lock_after_inactivity_minutes: Some(10),
        lock_after_timeout_minutes: Some(120),
        schedule: Some("{\"days\":[1,2,3,4,5],\"windows\":[[\"09:00\",\"17:00\"]]}".into()),
        custom_rules: Some("Ask before launching".into()),
    };
    // Wrong password fails re-auth.
    assert!(protection_service::save_rule(&core, uid, app.id, rule.profile_id, &good_rule, &reauth_password("Wrong-Pass-1!")).is_err());
    let saved = protection_service::save_rule(&core, uid, app.id, rule.profile_id, &good_rule, &reauth_password(TEST_PASSWORD))
        .expect("save rule");
    assert!(saved.require_auth_after_startup);
    assert_eq!(saved.lock_after_inactivity_minutes, Some(10));
    assert_eq!(saved.lock_after_timeout_minutes, Some(120));
    let fetched = protection_service::get_app_rule(&core, app.id, None).unwrap();
    assert_eq!(fetched.schedule.as_deref(), good_rule.schedule.as_deref());

    // Disabling protection requires re-auth; enabling does not.
    let err = protection_service::set_app_enabled(&core, uid, app.id, false, None).unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)));
    let disabled = protection_service::set_app_enabled(&core, uid, app.id, false, Some(&reauth_password(TEST_PASSWORD))).unwrap();
    assert!(!disabled.enabled);
    let enabled = protection_service::set_app_enabled(&core, uid, app.id, true, None).unwrap();
    assert!(enabled.enabled);

    // Rename.
    let renamed = protection_service::update_app(&core, uid, app.id, "Renamed Player", "Games", None).unwrap();
    assert_eq!(renamed.name, "Renamed Player");
    assert_eq!(renamed.category, "Games");
    assert!(protection_service::update_app(&core, uid, app.id, "  ", "Games", None).is_err());

    // Dashboard snapshot reflects the protected app.
    let summary = monitoring_service::dashboard_summary(&core, uid, true, false, false).unwrap();
    assert_eq!(summary.total_apps, 1);
    assert_eq!(summary.enabled_apps, 1);
    assert!(summary.agent_running);
    assert!(summary.pin_enabled == false && summary.hello_enabled == false);
    assert!(!summary.mfa_enabled);

    // Profiles: create, switch, guard-rails, delete. (Seeded profiles are
    // Default, Work and Guest, so use a different name here.)
    let profile = protection_service::create_profile(
        &core,
        uid,
        &ProfileInput {
            name: "Office".into(),
            description: Some("Office apps".into()),
        },
        &reauth_password(TEST_PASSWORD),
    )
    .expect("create profile");
    assert_eq!(profile.name, "Office");
    assert!(!profile.is_default);
    let profiles = protection_service::list_profiles(&core).unwrap();
    assert_eq!(profiles.len(), 4);
    let default_id = profiles.iter().find(|p| p.is_default).unwrap().id;
    let guest_id = profiles.iter().find(|p| p.is_guest).unwrap().id;
    // Built-in profiles cannot be renamed or deleted; duplicates rejected.
    assert!(protection_service::update_profile(&core, uid, default_id, &ProfileInput { name: "X".into(), description: None }, &reauth_password(TEST_PASSWORD)).is_err());
    assert!(protection_service::delete_profile(&core, uid, default_id, &reauth_password(TEST_PASSWORD)).is_err());
    assert!(protection_service::delete_profile(&core, uid, guest_id, &reauth_password(TEST_PASSWORD)).is_err());
    assert!(protection_service::create_profile(&core, uid, &ProfileInput { name: "office".into(), description: None }, &reauth_password(TEST_PASSWORD)).is_err());

    // Switch active profile (needs re-auth).
    assert!(protection_service::set_active_profile(&core, uid, profile.id, &reauth_password("Wrong-Pass-1!")).is_err());
    let active = protection_service::set_active_profile(&core, uid, profile.id, &reauth_password(TEST_PASSWORD)).unwrap();
    assert!(active.active);
    assert_eq!(protection_service::active_profile(&core).unwrap().name, "Office");
    // Active profile cannot be deleted; switch back first.
    assert!(protection_service::delete_profile(&core, uid, profile.id, &reauth_password(TEST_PASSWORD)).is_err());
    protection_service::set_active_profile(&core, uid, default_id, &reauth_password(TEST_PASSWORD)).unwrap();
    protection_service::delete_profile(&core, uid, profile.id, &reauth_password(TEST_PASSWORD)).expect("delete profile");
    assert_eq!(protection_service::list_profiles(&core).unwrap().len(), 3);

    // Pause / resume protection.
    assert!(!protection_service::is_protection_paused(&core));
    let err = protection_service::pause_protection(&core, uid, &reauth_password("Wrong-Pass-1!")).unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)));
    protection_service::pause_protection(&core, uid, &reauth_password(TEST_PASSWORD)).expect("pause");
    assert!(protection_service::is_protection_paused(&core));
    protection_service::resume_protection(&core, uid).expect("resume");
    assert!(!protection_service::is_protection_paused(&core));
    protection_service::lock_all(&core, Some(uid)).expect("lock all");

    // Remove app (needs re-auth).
    assert!(protection_service::remove_app(&core, uid, app.id, &reauth_password("Wrong-Pass-1!")).is_err());
    protection_service::remove_app(&core, uid, app.id, &reauth_password(TEST_PASSWORD)).expect("remove app");
    assert!(protection_service::list_apps(&core, None).unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Activity log, export, notifications
// ---------------------------------------------------------------------------

#[test]
fn activity_log_filters_exports_and_notifications() {
    let (core, _mailbox, uid) = verified_account();
    // Generate a few events.
    let _ = authentication_service::login(&core, "password", "Wrong-Pass-1!", None, "test", "PC");
    let _ = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC");
    protection_service::pause_protection(&core, uid, &reauth_password(TEST_PASSWORD)).unwrap();

    let page = monitoring_service::list_events(
        &core,
        &EventFilter {
            search: None,
            event_types: None,
            severity: None,
            from: None,
            to: None,
            limit: Some(100),
            offset: Some(0),
        },
    )
    .unwrap();
    assert!(page.total >= 4);
    assert!(page.items.iter().any(|e| e.event_type == "protection_paused"));

    // Filter by severity.
    let warnings = monitoring_service::list_events(
        &core,
        &EventFilter {
            search: None,
            event_types: None,
            severity: Some("warning".into()),
            from: None,
            to: None,
            limit: None,
            offset: None,
        },
    )
    .unwrap();
    assert!(!warnings.items.is_empty());
    assert!(warnings.items.iter().all(|e| e.severity == "warning"));

    // Search.
    let searched = monitoring_service::list_events(
        &core,
        &EventFilter {
            search: Some("paused".into()),
            event_types: None,
            severity: None,
            from: None,
            to: None,
            limit: None,
            offset: None,
        },
    )
    .unwrap();
    assert!(searched.items.iter().all(|e| e.description.to_lowercase().contains("paused")));
    assert!(searched.total >= 1);

    // Export JSON and CSV; exports must not leak the password.
    let filter = EventFilter { search: None, event_types: None, severity: None, from: None, to: None, limit: None, offset: None };
    let json = monitoring_service::export_events(&core, &filter, "json").unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["application"], "NEXLOCK");
    assert!(parsed["count"].as_u64().unwrap() >= 4);
    assert!(!json.contains(TEST_PASSWORD));
    let csv = monitoring_service::export_events(&core, &filter, "csv").unwrap();
    assert!(csv.starts_with("timestamp,event_type,severity,description,application,metadata\n"));
    assert!(csv.contains("protection_paused"));
    assert!(monitoring_service::export_events(&core, &filter, "xml").is_err());

    let counts = monitoring_service::event_counts(&core).unwrap();
    assert_eq!(counts.total, counts.info + counts.warning + counts.critical);

    // Notifications derive from events; marking all read clears the unread badge.
    let list = notification_service::list_in_app(&core, uid, 50).unwrap();
    assert!(list.iter().any(|n| n.event_type == "protection_paused"));
    assert!(notification_service::unread_count(&core, uid).unwrap() >= 1);
    notification_service::mark_all_read(&core, uid).unwrap();
    assert_eq!(notification_service::unread_count(&core, uid).unwrap(), 0);
    assert!(notification_service::list_in_app(&core, uid, 50).unwrap().iter().all(|n| n.read));

    // Notification preferences can disable in-app notifications.
    let mut prefs = repo::get_notification_prefs(&core.db.lock(), uid).unwrap();
    prefs.in_app_enabled = false;
    repo::save_notification_prefs(&core.db.lock(), uid, &prefs).unwrap();
    assert!(notification_service::list_in_app(&core, uid, 50).unwrap().is_empty());
    assert_eq!(notification_service::unread_count(&core, uid).unwrap(), 0);
}

#[test]
fn test_email_requires_verification_and_is_logged() {
    let (core, mailbox, uid) = verified_account();
    let outcome = nexlock_core::services::email_service::send_test_email(&core, uid).expect("test email");
    assert!(outcome.sent, "test email should be captured: {:?}", outcome.error);
    assert!(mailbox.last().subject.contains("Test email"));
    let log = nexlock_core::services::email_service::email_log(&core, 10).unwrap();
    assert!(log.iter().any(|l| l.notification_type == "test" && l.delivery_status == "sent"));
    assert!(nexlock_core::services::email_service::email_ready(&core, uid).unwrap());
}

#[test]
fn core_can_be_reopened_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    {
        let core = Core::open(dir.path()).expect("open core");
        configure_email(&core);
        email_verification_service::register(&core, TEST_EMAIL, TEST_PASSWORD, TEST_PASSWORD).unwrap();
        assert!(dir.path().join("nexlock.db").is_file());
        assert!(dir.path().join("key.bin").is_file());
    }
    // Re-open: key vault decrypts the existing key (DPAPI) and the account persists.
    let core = Core::open(dir.path()).expect("reopen core");
    let boot = authentication_service::bootstrap(&core, "0.1.0").unwrap();
    assert!(boot.has_account);
    assert_eq!(boot.email.as_deref(), Some(TEST_EMAIL));
    let cfg = nexlock_core::email::smtp::load_smtp_config(&core).expect("smtp config decrypts after reopen");
    assert_eq!(cfg.password, "app-password-for-tests");
}

#[test]
fn reset_lockout_with_totp_and_recovery_code() {
    let (core, _mailbox, uid) = verified_account();
    // Without MFA enabled, totp lockout reset is refused.
    assert!(authentication_service::reset_lockout_with_factor(&core, "totp", "123456").is_err());

    let (secret, codes) = enable_mfa(&core, uid);
    // Trigger lockout with 5 wrong passwords.
    for _ in 0..5 {
        let _ = authentication_service::login(&core, "password", "Definitely-Wrong-9!", None, "test", "PC");
    }
    assert!(authentication_service::primary_lockout(&core).locked);

    // Wrong TOTP fails and keeps the lockout active.
    let bad = if totp_code(&secret, 1) == "000000" { "111111" } else { "000000" };
    assert!(authentication_service::reset_lockout_with_factor(&core, "totp", bad).is_err());
    assert!(authentication_service::primary_lockout(&core).locked);

    // Valid TOTP clears the lockout immediately and logs auth_lockout_reset.
    authentication_service::reset_lockout_with_factor(&core, "totp", &totp_code(&secret, 1)).expect("reset via totp");
    assert!(!authentication_service::primary_lockout(&core).locked);
    assert!(authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").is_ok());

    // Trigger lockout again and clear with a single-use recovery code (MFA stays enabled).
    for _ in 0..5 {
        let _ = authentication_service::login(&core, "password", "Definitely-Wrong-9!", None, "test", "PC");
    }
    assert!(authentication_service::primary_lockout(&core).locked);
    authentication_service::reset_lockout_with_factor(&core, "recovery_code", &codes[0])
        .expect("reset via recovery code");
    assert!(!authentication_service::primary_lockout(&core).locked);
    assert!(mfa_service::is_enabled(&core, uid).unwrap());
    assert_eq!(mfa_service::status(&core, uid).unwrap().remaining_recovery_codes, 9);
    let evs = repo::events_by_types(&core.db.lock(), &["auth_lockout_reset"], 5).unwrap();
    assert_eq!(evs.len(), 2);
}

#[test]
fn uninstall_auth_requires_primary_mfa_and_optional_email() {
    // 1. No local account -> allowed immediately.
    let (empty_core, _mb) = test_core();
    assert!(authentication_service::authorize_uninstall(&empty_core, "password", "", None, None, None).is_ok());

    // 2. Account without MFA -> primary password required.
    let (core, mailbox, uid) = verified_account();
    assert!(authentication_service::authorize_uninstall(&core, "password", "Wrong-Pass-9!", None, None, None).is_err());
    assert!(authentication_service::authorize_uninstall(&core, "password", TEST_PASSWORD, None, None, None).is_ok());

    // 3. Enable MFA -> password alone refused; TOTP or recovery code accepted.
    let (secret, codes) = enable_mfa(&core, uid);
    assert!(authentication_service::authorize_uninstall(&core, "password", TEST_PASSWORD, None, None, None).is_err());
    assert!(authentication_service::authorize_uninstall(
        &core,
        "password",
        TEST_PASSWORD,
        Some(&totp_code(&secret, 1)),
        None,
        None,
    )
    .is_ok());
    assert!(authentication_service::authorize_uninstall(
        &core,
        "password",
        TEST_PASSWORD,
        None,
        Some(&codes[0]),
        None,
    )
    .is_ok());

    // 4. Turn on optional email verification for uninstall -> code required.
    {
        let conn = core.db.lock();
        let mut s = repo::get_app_settings(&conn);
        s.require_email_for_uninstall = true;
        repo::save_app_settings(&conn, &s).unwrap();
    }
    let info = authentication_service::uninstall_auth_info(&core).unwrap();
    assert!(info.email_required);
    reset_totp_replay(&core, uid);
    assert!(authentication_service::authorize_uninstall(
        &core,
        "password",
        TEST_PASSWORD,
        Some(&totp_code(&secret, 0)),
        None,
        None,
    )
    .is_err());
    mailbox.clear();
    let sent = authentication_service::send_uninstall_email_code(&core).expect("send uninstall code");
    assert!(sent.email_sent);
    let email_code = mailbox.last_code();
    let wrong_email = if email_code == "000000" { "111111" } else { "000000" };
    reset_totp_replay(&core, uid);
    assert!(authentication_service::authorize_uninstall(
        &core,
        "password",
        TEST_PASSWORD,
        Some(&totp_code(&secret, 0)),
        None,
        Some(wrong_email),
    )
    .is_err());
    reset_totp_replay(&core, uid);
    assert!(authentication_service::authorize_uninstall(
        &core,
        "password",
        TEST_PASSWORD,
        Some(&totp_code(&secret, 0)),
        None,
        Some(&email_code),
    )
    .is_ok());
    // Event audit check.
    let ok_evs = repo::events_by_types(&core.db.lock(), &["uninstall_authorized"], 10).unwrap();
    let deny_evs = repo::events_by_types(&core.db.lock(), &["uninstall_denied"], 10).unwrap();
    assert_eq!(ok_evs.len(), 4);
    assert!(deny_evs.len() >= 3);
}
