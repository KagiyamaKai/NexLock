use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::errors::{AppError, AppResult};

/// Argon2id parameters (OWASP-recommended minimum configuration).
pub const ARGON2_M_COST_KIB: u32 = 19_456;
pub const ARGON2_T_COST: u32 = 2;
pub const ARGON2_P_COST: u32 = 1;
pub const ARGON2_OUTPUT_LEN: usize = 32;

pub const MIN_PASSWORD_LEN: usize = 10;
pub const MAX_PASSWORD_LEN: usize = 128;

const COMMON_PASSWORDS: &[&str] = &[
    "password", "password1", "password123", "1234567890", "12345678910", "qwertyuiop",
    "qwerty123", "letmein123", "welcome123", "admin12345", "administrator", "iloveyou123",
    "changeme123", "p@ssw0rd", "passw0rd", "trustno1", "sunshine123", "football123",
    "monkey12345", "dragon12345", "abc1234567", "nexlock123", "nexlock2026",
];

fn argon2() -> Argon2<'static> {
    let params = Params::new(
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(ARGON2_OUTPUT_LEN),
    )
    .expect("valid argon2 params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hash a secret with Argon2id and return a PHC string.
pub fn hash_secret(secret: &str) -> AppResult<String> {
    let mut salt_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|_| AppError::Crypto)?;
    argon2()
        .hash_password(secret.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| AppError::Crypto)
}

/// Verify a secret against a stored Argon2id PHC string.
pub fn verify_secret(secret: &str, phc: &str) -> bool {
    let parsed = match PasswordHash::new(phc) {
        Ok(p) => p,
        Err(_) => return false,
    };
    argon2()
        .verify_password(secret.as_bytes(), &parsed)
        .is_ok()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordStrength {
    /// 0 (very weak) .. 4 (strong)
    pub score: u8,
    pub label: String,
    pub suggestions: Vec<String>,
    pub valid: bool,
}

fn char_classes(pw: &str) -> u8 {
    let lower = pw.chars().any(|c| c.is_ascii_lowercase());
    let upper = pw.chars().any(|c| c.is_ascii_uppercase());
    let digit = pw.chars().any(|c| c.is_ascii_digit());
    let symbol = pw.chars().any(|c| !c.is_ascii_alphanumeric() && !c.is_whitespace());
    lower as u8 + upper as u8 + digit as u8 + symbol as u8
}

fn has_repeat_run(pw: &str, min_run: usize) -> bool {
    let chars: Vec<char> = pw.chars().collect();
    if chars.len() < min_run {
        return false;
    }
    let mut run = 1usize;
    for i in 1..chars.len() {
        if chars[i] == chars[i - 1] {
            run += 1;
            if run >= min_run {
                return true;
            }
        } else {
            run = 1;
        }
    }
    false
}

fn has_simple_sequence(pw: &str) -> bool {
    let lower = pw.to_ascii_lowercase();
    let sequences = [
        "0123456789", "9876543210", "abcdefghijklmnopqrstuvwxyz", "zyxwvutsrqponmlkjihgfedcba",
        "qwertyuiop", "asdfghjkl", "zxcvbnm",
    ];
    // Look for 4+ consecutive characters from any sequence.
    let chars: Vec<char> = lower.chars().collect();
    for seq in sequences {
        for window in chars.windows(4) {
            let s: String = window.iter().collect();
            if seq.contains(&s) {
                return true;
            }
            let rev: String = window.iter().rev().collect();
            if seq.contains(&rev) {
                return true;
            }
        }
    }
    false
}

/// Validate a master password. Returns a user-facing message on failure.
pub fn validate_password(password: &str) -> Result<(), String> {
    let len = password.chars().count();
    if len < MIN_PASSWORD_LEN {
        return Err(format!("Password must be at least {MIN_PASSWORD_LEN} characters long."));
    }
    if len > MAX_PASSWORD_LEN {
        return Err(format!("Password must be at most {MAX_PASSWORD_LEN} characters long."));
    }
    if password.chars().any(|c| c.is_control()) {
        return Err("Password contains unsupported control characters.".into());
    }
    if password.trim().is_empty() {
        return Err("Password cannot be only spaces.".into());
    }
    let classes = char_classes(password);
    if classes < 3 {
        return Err(
            "Use at least three of: lowercase letters, uppercase letters, numbers, symbols.".into(),
        );
    }
    let lower = password.to_ascii_lowercase();
    if COMMON_PASSWORDS.iter().any(|c| lower == *c || lower.contains(c)) {
        return Err("That password contains a common word or pattern. Choose something less predictable.".into());
    }
    if has_repeat_run(password, 4) {
        return Err("Avoid repeating the same character four or more times.".into());
    }
    if has_simple_sequence(password) {
        return Err("Avoid keyboard or alphabet sequences like \"abcd\" or \"1234\".".into());
    }
    Ok(())
}

/// Validate a password against an optional account email (rejects passwords
/// that embed the local part of the email).
pub fn validate_password_for_email(password: &str, email: &str) -> Result<(), String> {
    validate_password(password)?;
    let local = email.split('@').next().unwrap_or("").to_lowercase();
    if local.len() >= 3 && password.to_lowercase().contains(&local) {
        return Err("Password should not contain your email name.".into());
    }
    Ok(())
}

/// Strength meter used by the UI (mirrors the validation rules).
pub fn password_strength(password: &str) -> PasswordStrength {
    let len = password.chars().count();
    let classes = char_classes(password);
    let mut suggestions: Vec<String> = Vec::new();
    let mut points: i32 = 0;

    if len >= 10 {
        points += 1;
    } else if !password.is_empty() {
        suggestions.push(format!("Use at least {MIN_PASSWORD_LEN} characters."));
    }
    if len >= 14 {
        points += 1;
    } else if len >= 10 {
        suggestions.push("14+ characters makes it much stronger.".into());
    }
    if len >= 18 {
        points += 1;
    }
    match classes {
        4 => points += 2,
        3 => points += 1,
        _ if !password.is_empty() => {
            suggestions.push("Mix upper and lower case letters, numbers, and symbols.".into());
        }
        _ => {}
    }

    let lower = password.to_ascii_lowercase();
    let mut penalized = false;
    if COMMON_PASSWORDS.iter().any(|c| lower == *c || lower.contains(c)) {
        points -= 2;
        penalized = true;
        suggestions.push("Avoid common words and patterns.".into());
    }
    if has_repeat_run(password, 4) || has_simple_sequence(password) {
        points -= 1;
        penalized = true;
        suggestions.push("Avoid repeated characters and keyboard/alphabet sequences.".into());
    }
    let validation = validate_password(password);
    if let Err(msg) = &validation {
        if suggestions.is_empty() || !penalized {
            suggestions.insert(0, msg.clone());
        }
    }
    if password.is_empty() {
        suggestions.clear();
    }

    let score = points.clamp(0, 4) as u8;
    let label = match score {
        0 => "Very weak",
        1 => "Weak",
        2 => "Fair",
        3 => "Good",
        _ => "Strong",
    }
    .to_string();

    PasswordStrength {
        score,
        label,
        suggestions,
        valid: validation.is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify_roundtrip() {
        let phc = hash_secret("Correct-Horse-9!").unwrap();
        assert!(phc.starts_with("$argon2id$v=19$"));
        assert!(phc.contains("m=19456,t=2,p=1"));
        assert!(verify_secret("Correct-Horse-9!", &phc));
        assert!(!verify_secret("correct-horse-9!", &phc));
        assert!(!verify_secret("", &phc));
    }

    #[test]
    fn hashes_are_salted() {
        let a = hash_secret("Same-Password-1!").unwrap();
        let b = hash_secret("Same-Password-1!").unwrap();
        assert_ne!(a, b);
        assert!(verify_secret("Same-Password-1!", &a));
        assert!(verify_secret("Same-Password-1!", &b));
    }

    #[test]
    fn malformed_hash_never_verifies() {
        assert!(!verify_secret("anything", "not-a-hash"));
        assert!(!verify_secret("anything", ""));
    }

    #[test]
    fn password_validation_rules() {
        assert!(validate_password("Str0ng!Tr4il#92").is_ok());
        assert!(validate_password("Str0ng!Passw0rd").is_err()); // contains a common word
        assert!(validate_password("short1!A").is_err());
        assert!(validate_password("alllowercaseletters").is_err());
        assert!(validate_password("ALLUPPERCASELETTERS").is_err());
        assert!(validate_password("1234567890123").is_err());
        assert!(validate_password("Password123!").is_err()); // common
        assert!(validate_password("Aaaa1!aaaaaa").is_err()); // repeated run
        assert!(validate_password("Abcd1!xyz99").is_err()); // sequence
        assert!(validate_password("Qwerty1!abc").is_err()); // keyboard sequence
        assert!(validate_password_for_email("Bob-Nexlock-9!", "bob@example.com").is_err());
        assert!(validate_password_for_email("Zebra!Cloud92x", "bob@example.com").is_ok());
    }

    #[test]
    fn strength_meter_behaviour() {
        assert_eq!(password_strength("").score, 0);
        assert!(!password_strength("abc").valid);
        let strong = password_strength("Tr0ub4dor&3xK9!");
        assert!(strong.valid);
        assert!(strong.score >= 3);
        let weak = password_strength("password");
        assert!(!weak.valid);
        assert!(weak.score <= 1);
    }
}
