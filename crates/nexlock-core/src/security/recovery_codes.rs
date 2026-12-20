use rand::rngs::OsRng;
use rand::RngCore;

use crate::security::encryption::sha256_hex;

/// 32 unambiguous characters (no I, O, 0, 1) → 5 bits per character.
pub const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
pub const RECOVERY_CODE_COUNT: usize = 10;
pub const RECOVERY_CODE_CHARS: usize = 12; // 60 bits of entropy, formatted XXXX-XXXX-XXXX

/// Generate one recovery code, e.g. `K7QM-9XTP-2WHD`.
pub fn generate_recovery_code() -> String {
    let mut rng = OsRng;
    let mut raw = String::with_capacity(RECOVERY_CODE_CHARS);
    for _ in 0..RECOVERY_CODE_CHARS {
        // 256 is a multiple of 32, so `byte % 32` is unbiased.
        let b = rng.next_u32() as u8;
        raw.push(RECOVERY_ALPHABET[(b as usize) % RECOVERY_ALPHABET.len()] as char);
    }
    format_code(&raw)
}

pub fn generate_recovery_codes() -> Vec<String> {
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut seen = std::collections::HashSet::new();
    while codes.len() < RECOVERY_CODE_COUNT {
        let code = generate_recovery_code();
        if seen.insert(code.clone()) {
            codes.push(code);
        }
    }
    codes
}

/// Uppercase and strip everything except letters and digits.
pub fn normalize_code(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Group normalized characters into blocks of four: `XXXX-XXXX-XXXX`.
pub fn format_code(normalized: &str) -> String {
    let clean: String = normalize_code(normalized);
    let mut out = String::with_capacity(clean.len() + clean.len() / 4);
    for (i, ch) in clean.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(ch);
    }
    out
}

/// Salted SHA-256 hash stored in `recovery_codes.code_hash`.
pub fn hash_recovery_code(salt_hex: &str, code: &str) -> String {
    let normalized = normalize_code(code);
    sha256_hex(format!("{salt_hex}:{normalized}").as_bytes())
}

/// Generate a fresh salt (hex) for a recovery code.
pub fn generate_salt() -> String {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    hex::encode(salt)
}

/// Validate the shape of a user-entered recovery code (12 base32-ish chars).
pub fn is_plausible_code(input: &str) -> bool {
    let n = normalize_code(input);
    n.len() == RECOVERY_CODE_CHARS && n.bytes().all(|b| RECOVERY_ALPHABET.contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_ten_unique_formatted_codes() {
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), 10);
        let unique: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(unique.len(), 10);
        for code in &codes {
            assert_eq!(code.len(), 14);
            assert_eq!(code.chars().filter(|c| *c == '-').count(), 2);
            assert!(is_plausible_code(code));
            // No ambiguous characters.
            assert!(!code.chars().any(|c| "IO01".contains(c)));
        }
        // Two batches should differ.
        assert_ne!(codes, generate_recovery_codes());
    }

    #[test]
    fn normalization_and_formatting() {
        assert_eq!(normalize_code("k7qm-9xtp 2whd"), "K7QM9XTP2WHD");
        assert_eq!(format_code("k7qm9xtp2whd"), "K7QM-9XTP-2WHD");
        assert_eq!(hash_recovery_code("salt", "K7QM-9XTP-2WHD"), hash_recovery_code("salt", "k7qm 9xtp 2whd"));
        assert_ne!(hash_recovery_code("salt1", "K7QM-9XTP-2WHD"), hash_recovery_code("salt2", "K7QM-9XTP-2WHD"));
        assert!(!is_plausible_code("short"));
        assert!(!is_plausible_code("IIII-OOOO-0000"));
    }
}
