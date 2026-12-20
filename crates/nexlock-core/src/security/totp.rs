use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha1::Sha1;
use subtle::ConstantTimeEq;

use crate::errors::{AppError, AppResult};

type HmacSha1 = Hmac<Sha1>;

pub const TOTP_PERIOD_SECS: u64 = 30;
pub const TOTP_DIGITS: u32 = 6;
pub const TOTP_SECRET_LEN: usize = 20;
pub const TOTP_ISSUER: &str = "NEXLOCK";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpError {
    /// Code is malformed or does not match any counter in the window.
    Invalid,
    /// Code matched a counter that was already used (or is older than the last accepted one).
    Replay,
}

/// 20 random bytes (160 bits), as recommended by RFC 4226 for SHA-1.
pub fn generate_secret() -> [u8; TOTP_SECRET_LEN] {
    let mut secret = [0u8; TOTP_SECRET_LEN];
    OsRng.fill_bytes(&mut secret);
    secret
}

/// RFC 4648 base32, uppercase, without padding (Google Authenticator format).
pub fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

/// Decode a base32 secret. Accepts lowercase, spaces, and optional padding.
pub fn base32_decode(input: &str) -> AppResult<Vec<u8>> {
    let cleaned: Vec<u8> = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
        .map(|c| c.to_ascii_uppercase() as u8)
        .collect();
    let mut out = Vec::with_capacity(cleaned.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for c in cleaned {
        let val = match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'2'..=b'7' => (c - b'2' + 26) as u32,
            _ => return Err(AppError::Validation("Invalid base32 secret.".into())),
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

/// RFC 4226 HOTP with the dynamic truncation from RFC 6238 (HMAC-SHA1).
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> String {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary: u32 = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    let modulo = 10u32.pow(digits);
    format!("{:0width$}", binary % modulo, width = digits as usize)
}

/// Current TOTP counter for a unix timestamp.
pub fn counter_for_time(unix_time: u64) -> u64 {
    unix_time / TOTP_PERIOD_SECS
}

pub fn totp_at(secret: &[u8], unix_time: u64) -> String {
    hotp(secret, counter_for_time(unix_time), TOTP_DIGITS)
}

/// Seconds until the current code expires (1..=30).
pub fn seconds_remaining(unix_time: u64) -> u64 {
    TOTP_PERIOD_SECS - (unix_time % TOTP_PERIOD_SECS)
}

fn constant_time_digits_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Verify a 6-digit TOTP code with a ±`window` step drift allowance and
/// replay protection.
///
/// Returns the accepted counter. A code is accepted only if its counter is
/// strictly greater than `last_accepted_counter`. If the code is valid for a
/// counter that was already used, [`TotpError::Replay`] is returned.
pub fn verify_totp(
    secret: &[u8],
    code: &str,
    last_accepted_counter: Option<i64>,
    unix_time: u64,
    window: i64,
) -> Result<u64, TotpError> {
    let code: String = code.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if code.len() != TOTP_DIGITS as usize || !code.chars().all(|c| c.is_ascii_digit()) {
        return Err(TotpError::Invalid);
    }
    let now = counter_for_time(unix_time) as i64;
    let mut matched_used = false;
    // Check the current step first, then neighbors.
    let offsets: Vec<i64> = std::iter::once(0)
        .chain((1..=window).flat_map(|d| [d, -d]))
        .collect();
    for off in offsets {
        let c = now + off;
        if c < 0 {
            continue;
        }
        let expected = hotp(secret, c as u64, TOTP_DIGITS);
        if constant_time_digits_eq(&expected, &code) {
            match last_accepted_counter {
                Some(last) if c <= last => {
                    matched_used = true;
                }
                _ => return Ok(c as u64),
            }
        }
    }
    if matched_used {
        Err(TotpError::Replay)
    } else {
        Err(TotpError::Invalid)
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::new();
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// `otpauth://totp/...` provisioning URI compatible with Google Authenticator.
pub fn otpauth_url(account_email: &str, secret_b32: &str) -> String {
    let label = format!("{}:{}", percent_encode(TOTP_ISSUER), percent_encode(account_email));
    format!(
        "otpauth://totp/{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
        label,
        secret_b32,
        TOTP_ISSUER,
        TOTP_DIGITS,
        TOTP_PERIOD_SECS
    )
}

/// Render a provisioning URI as an SVG QR code string.
pub fn qr_svg(data: &str) -> AppResult<String> {
    use qrcode::render::svg;
    let code = qrcode::QrCode::new(data.as_bytes())
        .map_err(|e| AppError::Internal(format!("QR generation failed: {e}")))?;
    let image = code
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .quiet_zone(true)
        .dark_color(svg::Color("#171717"))
        .light_color(svg::Color("#FFFFFF"))
        .build();
    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 test secret: ASCII "12345678901234567890".
    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_sha1_vectors_truncated_to_six_digits() {
        // RFC 6238 Appendix B lists 8-digit outputs for these times; the
        // 6-digit code is the last 6 digits of the same truncated value.
        let vectors: [(u64, &str); 6] = [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ];
        for (time, expected) in vectors {
            assert_eq!(totp_at(RFC_SECRET, time), expected, "time {time}");
        }
    }

    #[test]
    fn base32_matches_rfc4648_vectors_and_roundtrips() {
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_encode(RFC_SECRET), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(), RFC_SECRET);
        assert_eq!(base32_decode("mzxw6ytboi").unwrap(), b"foobar");
        assert_eq!(base32_decode("MZXW 6YTB OI======").unwrap(), b"foobar");
        let secret = generate_secret();
        assert_eq!(secret.len(), 20);
        let encoded = base32_encode(&secret);
        assert_eq!(encoded.len(), 32);
        assert_eq!(base32_decode(&encoded).unwrap(), secret);
        assert!(base32_decode("not-base32!").is_err());
    }

    #[test]
    fn verification_window_and_replay_protection() {
        let t = 1_700_000_000u64;
        let secret = b"0123456789abcdefghij";
        let now_code = totp_at(secret, t);
        let prev_code = totp_at(secret, t - 30);
        let next_code = totp_at(secret, t + 30);
        let old_code = totp_at(secret, t - 90);

        // Current code accepted.
        let c = verify_totp(secret, &now_code, None, t, 1).unwrap();
        assert_eq!(c, counter_for_time(t));
        // ±1 step accepted.
        assert!(verify_totp(secret, &prev_code, None, t, 1).is_ok());
        assert!(verify_totp(secret, &next_code, None, t, 1).is_ok());
        // Outside window rejected.
        assert_eq!(verify_totp(secret, &old_code, None, t, 1), Err(TotpError::Invalid));
        // Window 0 rejects neighbors.
        assert_eq!(verify_totp(secret, &prev_code, None, t, 0), Err(TotpError::Invalid));

        // Replay of the same code rejected.
        let accepted = verify_totp(secret, &now_code, None, t, 1).unwrap() as i64;
        assert_eq!(
            verify_totp(secret, &now_code, Some(accepted), t, 1),
            Err(TotpError::Replay)
        );
        // Older code rejected once a newer counter was accepted.
        assert_eq!(
            verify_totp(secret, &prev_code, Some(accepted), t, 1),
            Err(TotpError::Replay)
        );
        // Next step still accepted.
        assert!(verify_totp(secret, &next_code, Some(accepted), t, 1).is_ok());

        // Malformed codes.
        assert_eq!(verify_totp(secret, "12345", None, t, 1), Err(TotpError::Invalid));
        assert_eq!(verify_totp(secret, "abcdef", None, t, 1), Err(TotpError::Invalid));
        assert_eq!(verify_totp(secret, "", None, t, 1), Err(TotpError::Invalid));
    }

    #[test]
    fn otpauth_url_and_qr() {
        let secret = base32_encode(RFC_SECRET);
        let url = otpauth_url("user@example.com", &secret);
        assert_eq!(
            url,
            format!(
                "otpauth://totp/NEXLOCK:user%40example.com?secret={secret}&issuer=NEXLOCK&algorithm=SHA1&digits=6&period=30"
            )
        );
        let svg = qr_svg(&url).unwrap();
        assert!(svg.contains("<svg"), "unexpected QR output: {}", &svg[..svg.len().min(80)]);
        assert!(svg.trim_end().ends_with("</svg>"));
    }

    #[test]
    fn seconds_remaining_is_within_period() {
        assert_eq!(seconds_remaining(0), 30);
        assert_eq!(seconds_remaining(29), 1);
        assert_eq!(seconds_remaining(30), 30);
        assert_eq!(seconds_remaining(31), 29);
    }
}
