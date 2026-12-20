use rand::rngs::OsRng;
use rand::RngCore;
use subtle::ConstantTimeEq;

use crate::security::encryption::{random_token_hex, sha256_hex};

pub const EMAIL_CODE_LEN: usize = 6;

/// Unbiased 6-digit numeric code using rejection sampling.
pub fn generate_email_code() -> String {
    let mut rng = OsRng;
    loop {
        let v = rng.next_u32();
        // Largest multiple of 1_000_000 that fits in u32.
        let zone = (u32::MAX / 1_000_000) * 1_000_000;
        if v < zone {
            return format!("{:06}", v % 1_000_000);
        }
    }
}

/// 32 random bytes, hex encoded (64 chars). Only its SHA-256 is stored.
pub fn generate_link_token() -> String {
    random_token_hex()
}

/// Normalize a user-entered email code (digits only).
pub fn normalize_email_code(input: &str) -> String {
    input.chars().filter(|c| c.is_ascii_digit()).collect()
}

/// HMAC-SHA256(pepper, code) hex. The pepper lives in the DPAPI-protected key file.
pub fn hash_email_code(pepper: &[u8; 32], code: &str) -> String {
    let normalized = normalize_email_code(code);
    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(pepper)
        .expect("hmac accepts any key size");
    hmac::Mac::update(&mut mac, normalized.as_bytes());
    hex::encode(hmac::Mac::finalize(mac).into_bytes())
}

/// SHA-256 hex of the link token string.
pub fn hash_link_token(token: &str) -> String {
    sha256_hex(token.trim().as_bytes())
}

/// Constant-time comparison of two hex/base64 strings.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn is_valid_code_shape(code: &str) -> bool {
    let n = normalize_email_code(code);
    n.len() == EMAIL_CODE_LEN
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_six_digits_and_vary() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..50 {
            let c = generate_email_code();
            assert_eq!(c.len(), 6);
            assert!(c.chars().all(|ch| ch.is_ascii_digit()));
            seen.insert(c);
        }
        assert!(seen.len() > 40, "codes should be random");
        assert!(is_valid_code_shape("012345"));
        assert!(!is_valid_code_shape("12345"));
        assert!(!is_valid_code_shape("1234567"));
        assert_eq!(normalize_email_code(" 123 456 "), "123456");
    }

    #[test]
    fn hashes_are_pepper_and_token_sensitive() {
        let pepper = [7u8; 32];
        let other = [8u8; 32];
        let h1 = hash_email_code(&pepper, "123456");
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, hash_email_code(&pepper, " 123-456 "));
        assert_ne!(h1, hash_email_code(&pepper, "123457"));
        assert_ne!(h1, hash_email_code(&other, "123456"));

        let token = generate_link_token();
        assert_eq!(token.len(), 64);
        let th = hash_link_token(&token);
        assert_eq!(th, hash_link_token(&format!(" {token} ")));
        assert_ne!(th, hash_link_token(&generate_link_token()));
        assert!(constant_time_eq(&th, &hash_link_token(&token)));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
    }
}
