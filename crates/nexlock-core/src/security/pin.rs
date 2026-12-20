use crate::errors::AppResult;
use crate::security::password::{hash_secret, verify_secret};

pub const MIN_PIN_LEN: usize = 4;
pub const MAX_PIN_LEN: usize = 12;

/// Validate a PIN: 4-12 ASCII digits, no trivial patterns.
pub fn validate_pin(pin: &str) -> Result<(), String> {
    let len = pin.chars().count();
    if !(MIN_PIN_LEN..=MAX_PIN_LEN).contains(&len) {
        return Err(format!("PIN must be {MIN_PIN_LEN} to {MAX_PIN_LEN} digits."));
    }
    if !pin.chars().all(|c| c.is_ascii_digit()) {
        return Err("PIN can only contain digits.".into());
    }
    let digits: Vec<u8> = pin.bytes().map(|b| b - b'0').collect();
    // All identical digits (0000, 111111, ...).
    if digits.windows(2).all(|w| w[0] == w[1]) {
        return Err("Avoid a PIN made of the same digit repeated.".into());
    }
    // Sequential ascending / descending (1234, 4321, 987654, ...).
    let ascending = digits.windows(2).all(|w| w[1] == (w[0] + 1) % 10);
    let descending = digits.windows(2).all(|w| w[0] == (w[1] + 1) % 10);
    if ascending || descending {
        return Err("Avoid sequential PINs like 1234 or 4321.".into());
    }
    // Repeated short block (1212, 123123, 121212, ...).
    for block in 1..=3usize {
        if len % block == 0 && len > block {
            let pattern = &digits[..block];
            if digits.chunks(block).all(|c| c == pattern) {
                return Err("Avoid repeating patterns in your PIN.".into());
            }
        }
    }
    // Very common PINs that are not otherwise caught.
    const COMMON: &[&str] = &["2580", "1379", "1590", "1470", "0852", "1593", "6969", "1122", "1010", "2020", "4321", "1234"];
    if COMMON.contains(&pin) {
        return Err("That PIN is too common. Choose another one.".into());
    }
    Ok(())
}

pub fn hash_pin(pin: &str) -> AppResult<String> {
    hash_secret(pin)
}

pub fn verify_pin(pin: &str, phc: &str) -> bool {
    verify_secret(pin, phc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_format_rules() {
        assert!(validate_pin("4829").is_ok());
        assert!(validate_pin("903715").is_ok());
        assert!(validate_pin("482915730264").is_ok());
        assert!(validate_pin("482").is_err()); // too short
        assert!(validate_pin("4829157302641").is_err()); // 13 digits
        assert!(validate_pin("12a4").is_err());
        assert!(validate_pin("").is_err());
        assert!(validate_pin("0000").is_err());
        assert!(validate_pin("111111").is_err());
        assert!(validate_pin("1234").is_err());
        assert!(validate_pin("4321").is_err());
        assert!(validate_pin("987654").is_err());
        assert!(validate_pin("1212").is_err());
        assert!(validate_pin("121212").is_err());
        assert!(validate_pin("123123").is_err());
        assert!(validate_pin("2580").is_err());
    }

    #[test]
    fn pin_hash_and_verify() {
        let phc = hash_pin("482915").unwrap();
        assert!(verify_pin("482915", &phc));
        assert!(!verify_pin("482916", &phc));
    }
}
