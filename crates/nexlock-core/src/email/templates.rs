//! HTML + plain-text email templates. Templates never contain passwords, PINs,
//! TOTP codes, recovery codes or SMTP credentials.

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn layout(title: &str, intro: &str, body_html: &str, footer: &str) -> String {
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
</head>
<body style="margin:0;padding:0;background-color:#F5F5F5;font-family:'Segoe UI',Arial,sans-serif;color:#171717;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#F5F5F5;padding:32px 12px;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;background-color:#FFFFFF;border:1px solid #E5E5E5;border-radius:12px;">
          <tr>
            <td style="padding:28px 32px 8px 32px;">
              <table role="presentation" cellpadding="0" cellspacing="0"><tr>
                <td style="vertical-align:middle;padding-right:10px;">
                  <svg width="28" height="28" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
                    <path d="M12 2.5L4.5 5.5V11.2C4.5 16 7.7 20.1 12 21.5C16.3 20.1 19.5 16 19.5 11.2V5.5L12 2.5Z" fill="#2563EB"/>
                    <rect x="9" y="11" width="6" height="5" rx="1" fill="#FFFFFF"/>
                    <path d="M10.2 11V9.6C10.2 8.6 11 7.8 12 7.8C13 7.8 13.8 8.6 13.8 9.6V11" stroke="#FFFFFF" stroke-width="1.4" fill="none"/>
                  </svg>
                </td>
                <td style="vertical-align:middle;font-size:17px;font-weight:600;letter-spacing:0.4px;color:#171717;">NEXLOCK</td>
              </tr></table>
            </td>
          </tr>
          <tr>
            <td style="padding:8px 32px 0 32px;">
              <h1 style="margin:0 0 12px 0;font-size:20px;font-weight:600;color:#171717;">{title}</h1>
              <p style="margin:0 0 18px 0;font-size:14px;line-height:1.55;color:#404040;">{intro}</p>
              {body_html}
            </td>
          </tr>
          <tr>
            <td style="padding:22px 32px 26px 32px;">
              <hr style="border:none;border-top:1px solid #E5E5E5;margin:0 0 14px 0;">
              <p style="margin:0;font-size:12px;line-height:1.55;color:#737373;">{footer}</p>
            </td>
          </tr>
        </table>
        <p style="margin:16px 0 0 0;font-size:11px;color:#A3A3A3;">NEXLOCK never asks for your master password, PIN, or authenticator codes by email.</p>
      </td>
    </tr>
  </table>
</body>
</html>"##,
        title = escape_html(title),
        intro = escape_html(intro),
        body_html = body_html,
        footer = footer,
    )
}

fn code_block(code: &str) -> String {
    let spaced: Vec<String> = code.chars().map(|c| escape_html(&c.to_string())).collect();
    let display = spaced.join("&nbsp;&nbsp;");
    format!(
        r#"<div style="margin:0 0 18px 0;padding:16px 12px;background-color:#F5F5F5;border:1px solid #E5E5E5;border-radius:10px;text-align:center;">
  <div style="font-family:Consolas,'Cascadia Mono',monospace;font-size:30px;font-weight:600;letter-spacing:6px;color:#171717;">{display}</div>
</div>"#
    )
}

fn button(url: &str, label: &str) -> String {
    let safe_url = escape_html(url);
    format!(
        r#"<table role="presentation" cellpadding="0" cellspacing="0" style="margin:0 0 16px 0;"><tr>
  <td style="border-radius:8px;background-color:#2563EB;">
    <a href="{safe_url}" style="display:inline-block;padding:11px 22px;font-size:14px;font-weight:600;color:#FFFFFF;text-decoration:none;border-radius:8px;">{label}</a>
  </td>
</tr></table>
<p style="margin:0 0 18px 0;font-size:12px;line-height:1.5;color:#737373;word-break:break-all;">If the button does not work, copy this link into NEXLOCK or your browser:<br><span style="font-family:Consolas,monospace;color:#404040;">{safe_url}</span></p>"#
    )
}

pub struct EmailContent {
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// Email verification message (code + `nexlock://` link).
pub fn verification_email(email: &str, code: &str, link: &str, expires_minutes: i64) -> EmailContent {
    let subject = "Verify your NEXLOCK email address".to_string();
    let body_html = format!(
        r#"<p style="margin:0 0 8px 0;font-size:13px;color:#737373;">Enter this code in NEXLOCK to verify <strong style="color:#171717;">{email}</strong>:</p>
{code}
{button}
<p style="margin:0 0 8px 0;font-size:13px;line-height:1.55;color:#404040;">This code expires in {expires_minutes} minutes and can be used once. The verification button opens NEXLOCK on your computer.</p>
<div style="margin:0 0 18px 0;padding:12px 14px;background-color:#FAFAFA;border:1px solid #E5E5E5;border-radius:8px;font-size:12.5px;line-height:1.55;color:#525252;">
  <strong style="color:#171717;">Security notice:</strong> Verifying your email does not enable two-factor authentication and does not unlock any protected application. If you did not create a NEXLOCK account, you can ignore this email.
</div>"#,
        email = escape_html(email),
        code = code_block(code),
        button = button(link, "Verify Email"),
        expires_minutes = expires_minutes,
    );
    let text = format!(
        "NEXLOCK - Verify your email address\n\nEnter this code in NEXLOCK to verify {email}:\n\n    {code}\n\nOr open this link on your computer:\n{link}\n\nThe code expires in {expires_minutes} minutes and can be used once.\n\nSecurity notice: verifying your email does not enable two-factor authentication and does not unlock any protected application. If you did not create a NEXLOCK account, ignore this email.\n"
    );
    EmailContent {
        subject,
        text,
        html: layout(
            "Verify your email address",
            &format!("Confirm {email} to finish setting up your NEXLOCK account."),
            &body_html,
            "You received this email because this address was registered for NEXLOCK on your computer.",
        ),
    }
}

/// Email change verification sent to the NEW address.
pub fn email_change_email(new_email: &str, code: &str, link: &str, expires_minutes: i64) -> EmailContent {
    let subject = "Confirm your new NEXLOCK email address".to_string();
    let body_html = format!(
        r#"<p style="margin:0 0 8px 0;font-size:13px;color:#737373;">Enter this code in NEXLOCK to confirm <strong style="color:#171717;">{new_email}</strong> as your new registered email:</p>
{code}
{button}
<p style="margin:0 0 8px 0;font-size:13px;line-height:1.55;color:#404040;">This code expires in {expires_minutes} minutes and can be used once. Your old address stays registered until this step is completed.</p>
<div style="margin:0 0 18px 0;padding:12px 14px;background-color:#FAFAFA;border:1px solid #E5E5E5;border-radius:8px;font-size:12.5px;line-height:1.55;color:#525252;">
  <strong style="color:#171717;">Security notice:</strong> Changing your email requires your password or PIN and your authenticator code inside NEXLOCK. If you did not request this change, do not share this code and review your account security.
</div>"#,
        new_email = escape_html(new_email),
        code = code_block(code),
        button = button(link, "Confirm Email"),
        expires_minutes = expires_minutes,
    );
    let text = format!(
        "NEXLOCK - Confirm your new email address\n\nEnter this code in NEXLOCK to confirm {new_email}:\n\n    {code}\n\nOr open this link:\n{link}\n\nThis code expires in {expires_minutes} minutes and can be used once. Your old address stays registered until this step is completed.\n\nIf you did not request this change, do not share this code.\n"
    );
    EmailContent {
        subject,
        text,
        html: layout(
            "Confirm your new email address",
            "A request was made inside NEXLOCK to change your registered email address.",
            &body_html,
            "You received this email because this address was entered as the new registered email for NEXLOCK.",
        ),
    }
}

/// Password recovery message (code + `nexlock://` link).
pub fn password_reset_email(email: &str, code: &str, link: &str, expires_minutes: i64) -> EmailContent {
    let subject = "Your NEXLOCK password recovery code".to_string();
    let body_html = format!(
        r#"<p style="margin:0 0 8px 0;font-size:13px;color:#737373;">Enter this code in NEXLOCK to start resetting the password for <strong style="color:#171717;">{email}</strong>:</p>
{code}
{button}
<p style="margin:0 0 8px 0;font-size:13px;line-height:1.55;color:#404040;">This code expires in {expires_minutes} minutes and can be used once. Resetting your password still requires your Google Authenticator code or a recovery code when MFA is enabled, and it signs out every session.</p>
<div style="margin:0 0 18px 0;padding:12px 14px;background-color:#FAFAFA;border:1px solid #E5E5E5;border-radius:8px;font-size:12.5px;line-height:1.55;color:#525252;">
  <strong style="color:#171717;">Security notice:</strong> An email code alone can never disable two-factor authentication or change your password. If you did not request a password reset, ignore this email and consider changing your password.
</div>"#,
        email = escape_html(email),
        code = code_block(code),
        button = button(link, "Start Password Reset"),
        expires_minutes = expires_minutes,
    );
    let text = format!(
        "NEXLOCK - Password recovery\n\nEnter this code in NEXLOCK to start resetting the password for {email}:\n\n    {code}\n\nOr open this link on your computer:\n{link}\n\nThe code expires in {expires_minutes} minutes and can be used once. Resetting your password still requires your authenticator code or a recovery code when MFA is enabled.\n\nIf you did not request this, ignore this email.\n"
    );
    EmailContent {
        subject,
        text,
        html: layout(
            "Reset your password",
            "We received a request to recover your NEXLOCK account.",
            &body_html,
            "You received this email because a password recovery was requested for your NEXLOCK account.",
        ),
    }
}

/// Generic security notification. `lines` are plain text (never secrets).
pub fn notification_email(title: &str, intro: &str, lines: &[String], security_note: &str) -> EmailContent {
    let subject = format!("NEXLOCK: {title}");
    let mut body_html = String::new();
    for line in lines {
        body_html.push_str(&format!(
            r#"<p style="margin:0 0 8px 0;font-size:13.5px;line-height:1.55;color:#404040;">{}</p>"#,
            escape_html(line)
        ));
    }
    body_html.push_str(&format!(
        r#"<div style="margin:14px 0 18px 0;padding:12px 14px;background-color:#FAFAFA;border:1px solid #E5E5E5;border-radius:8px;font-size:12.5px;line-height:1.55;color:#525252;">{}</div>"#,
        escape_html(security_note)
    ));
    let mut text = format!("NEXLOCK - {title}\n\n{intro}\n\n");
    for line in lines {
        text.push_str(line);
        text.push('\n');
    }
    text.push_str(&format!("\n{security_note}\n"));
    EmailContent {
        subject,
        text,
        html: layout(title, intro, &body_html, security_note),
    }
}

pub fn test_email(account_email: &str) -> EmailContent {
    notification_email(
        "Test email",
        "This is a test message from NEXLOCK.",
        &[
            format!("SMTP settings are working. Security notifications for {account_email} will be delivered to this inbox."),
            "No passwords, PINs, authenticator codes, or recovery codes are ever included in NEXLOCK notification emails.".to_string(),
        ],
        "If you did not expect this email, someone with access to your NEXLOCK settings sent it.",
    )
}

/// Security alert sent when failed unlock attempts trigger intruder webcam capture.
pub fn intruder_alert_email(reason: &str, captured_at: &str, photo_attached: bool) -> EmailContent {
    let mut lines = vec![
        format!("Trigger: {reason}"),
        format!("Captured at: {captured_at}"),
    ];
    if photo_attached {
        lines.push("A webcam snapshot taken during the failed unlock attempts is attached to this email as a JPEG image.".to_string());
    } else {
        lines.push("No webcam snapshot could be attached (camera unavailable or access denied).".to_string());
    }
    lines.push("If this was not you, review your Activity Log in NEXLOCK and consider changing your master password.".to_string());
    notification_email(
        "Intruder alert: failed unlock attempts",
        "Repeated failed unlock attempts were detected on your NEXLOCK account.",
        &lines,
        "This photo was sent directly via your configured SMTP server. NEXLOCK never asks for passwords, PINs, or authenticator codes by email.",
    )
}
