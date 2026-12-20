//! Stateless, HMAC-SHA256 signed access and refresh tokens.
//!
//! The server holds only `CLOUD_TOKEN_SECRET` (from the environment). Access
//! and refresh tokens use domain-separated keys derived from that secret so a
//! refresh token can never be accepted as an access token and vice versa.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

const PREFIX: &str = "nxc1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// User id (UUID string).
    pub sub: String,
    pub email: String,
    /// Token kind: "access" or "refresh".
    pub typ: String,
    pub iat: i64,
    pub exp: i64,
    /// Unique token id.
    pub jti: String,
}

#[derive(Clone)]
pub struct TokenKeys {
    access: Vec<u8>,
    refresh: Vec<u8>,
}

fn derive(secret: &[u8], label: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(label);
    mac.finalize().into_bytes().to_vec()
}

impl TokenKeys {
    pub fn from_secret(secret: &[u8]) -> Self {
        TokenKeys {
            access: derive(secret, b"nexlock-cloud-access-v1"),
            refresh: derive(secret, b"nexlock-cloud-refresh-v1"),
        }
    }

    fn key_for(&self, typ: &str) -> Option<&[u8]> {
        match typ {
            "access" => Some(&self.access),
            "refresh" => Some(&self.refresh),
            _ => None,
        }
    }

    pub fn sign(&self, claims: &Claims) -> Result<String, String> {
        let key = self.key_for(&claims.typ).ok_or("unknown token type")?;
        let payload = serde_json::to_vec(claims).map_err(|e| e.to_string())?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload);
        let signing_input = format!("{PREFIX}.{payload_b64}");
        let mut mac = HmacSha256::new_from_slice(key).map_err(|e| e.to_string())?;
        mac.update(signing_input.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        Ok(format!("{signing_input}.{sig}"))
    }

    /// Verify signature, token kind, and expiry. Returns the claims on success.
    pub fn verify(&self, token: &str, expected_typ: &str, now: i64) -> Result<Claims, String> {
        let mut parts = token.split('.');
        let prefix = parts.next().ok_or("malformed token")?;
        let payload_b64 = parts.next().ok_or("malformed token")?;
        let sig_b64 = parts.next().ok_or("malformed token")?;
        if parts.next().is_some() || prefix != PREFIX {
            return Err("malformed token".into());
        }
        let sig = URL_SAFE_NO_PAD.decode(sig_b64).map_err(|_| "malformed token")?;
        let key = self.key_for(expected_typ).ok_or("unknown token type")?;
        let signing_input = format!("{PREFIX}.{payload_b64}");
        let mut mac = HmacSha256::new_from_slice(key).map_err(|e| e.to_string())?;
        mac.update(signing_input.as_bytes());
        mac.verify_slice(&sig).map_err(|_| "invalid token signature")?;
        let payload = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| "malformed token")?;
        let claims: Claims = serde_json::from_slice(&payload).map_err(|_| "malformed token")?;
        if claims.typ != expected_typ {
            return Err("wrong token type".into());
        }
        if claims.exp <= now {
            return Err("token expired".into());
        }
        if claims.sub.is_empty() || claims.jti.is_empty() {
            return Err("malformed token".into());
        }
        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(typ: &str, exp: i64) -> Claims {
        Claims {
            sub: "11111111-1111-1111-1111-111111111111".into(),
            email: "a@example.com".into(),
            typ: typ.into(),
            iat: 100,
            exp,
            jti: "22222222-2222-2222-2222-222222222222".into(),
        }
    }

    #[test]
    fn roundtrip_and_kind_separation() {
        let keys = TokenKeys::from_secret(b"test-secret-that-is-long-enough-1234567890");
        let access = keys.sign(&claims("access", 1000)).unwrap();
        let refresh = keys.sign(&claims("refresh", 1000)).unwrap();
        assert_eq!(keys.verify(&access, "access", 500).unwrap().sub, claims("access", 1000).sub);
        assert_eq!(keys.verify(&refresh, "refresh", 500).unwrap().typ, "refresh");
        assert!(keys.verify(&access, "refresh", 500).is_err());
        assert!(keys.verify(&refresh, "access", 500).is_err());
    }

    #[test]
    fn rejects_expired_tampered_and_foreign_tokens() {
        let keys = TokenKeys::from_secret(b"secret-one-0123456789abcdefghijklmnop");
        let other = TokenKeys::from_secret(b"secret-two-0123456789abcdefghijklmnop");
        let tok = keys.sign(&claims("access", 1000)).unwrap();
        assert!(keys.verify(&tok, "access", 1000).is_err());
        assert!(other.verify(&tok, "access", 500).is_err());
        let mut tampered = tok.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(keys.verify(&tampered, "access", 500).is_err());
        assert!(keys.verify("garbage", "access", 500).is_err());
        assert!(keys.verify("nxc1.abc", "access", 500).is_err());
    }
}
