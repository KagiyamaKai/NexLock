use chrono::{DateTime, Duration, Utc};

/// Current UTC time formatted as ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn now_iso() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Format a timestamp as ISO-8601 UTC.
pub fn to_iso(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Parse an ISO-8601 timestamp produced by [`now_iso`] / [`to_iso`].
pub fn parse_iso(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

pub fn now_plus_secs(secs: i64) -> String {
    to_iso(Utc::now() + Duration::seconds(secs))
}

pub fn now_plus_minutes(mins: i64) -> String {
    to_iso(Utc::now() + Duration::minutes(mins))
}

pub fn is_expired(iso: &str) -> bool {
    match parse_iso(iso) {
        Some(t) => t <= Utc::now(),
        None => true,
    }
}

pub fn seconds_until(iso: &str) -> i64 {
    match parse_iso(iso) {
        Some(t) => (t - Utc::now()).num_seconds().max(0),
        None => 0,
    }
}

/// Seconds elapsed since an ISO timestamp (0 if in the future or unparseable).
pub fn seconds_since(iso: &str) -> i64 {
    match parse_iso(iso) {
        Some(t) => (Utc::now() - t).num_seconds().max(0),
        None => 0,
    }
}

/// Data directory: `%LOCALAPPDATA%\NEXLOCK` (override with `NEXLOCK_DATA_DIR`).
pub fn data_dir() -> std::path::PathBuf {
    if let Some(d) = std::env::var_os("NEXLOCK_DATA_DIR") {
        if !d.is_empty() {
            return std::path::PathBuf::from(d);
        }
    }
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    base.join("NEXLOCK")
}

/// Basic RFC-5322-ish email validation (no external regex dependency).
pub fn validate_email(email: &str) -> Result<String, String> {
    let trimmed = email.trim().to_lowercase();
    if trimmed.is_empty() {
        return Err("Enter an email address.".into());
    }
    if trimmed.len() > 254 {
        return Err("That email address is too long.".into());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Enter a valid email address.".into());
    }
    let mut parts = trimmed.split('@');
    let local = parts.next().unwrap_or("");
    let domain = match parts.next() {
        Some(d) => d,
        None => return Err("Enter a valid email address.".into()),
    };
    if parts.next().is_some() {
        return Err("Enter a valid email address.".into());
    }
    if local.is_empty() || local.len() > 64 || local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return Err("Enter a valid email address.".into());
    }
    if !local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c))
    {
        return Err("Enter a valid email address.".into());
    }
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return Err("Enter a valid email address.".into());
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.iter().any(|l| {
        l.is_empty()
            || l.len() > 63
            || l.starts_with('-')
            || l.ends_with('-')
            || !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    }) {
        return Err("Enter a valid email address.".into());
    }
    let tld = labels.last().copied().unwrap_or("");
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err("Enter a valid email address.".into());
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_validation() {
        assert!(validate_email("User@Example.com").is_ok());
        assert_eq!(validate_email(" User@Example.com ").unwrap(), "user@example.com");
        assert!(validate_email("yakuzo12690@gmail.com").is_ok());
        assert!(validate_email("no-at-sign").is_err());
        assert!(validate_email("a@b").is_err());
        assert!(validate_email("a b@c.com").is_err());
        assert!(validate_email("a@@b.com").is_err());
        assert!(validate_email("a@b..com").is_err());
        assert!(validate_email("a@-b.com").is_err());
        assert!(validate_email("").is_err());
    }

    #[test]
    fn iso_roundtrip() {
        let s = now_iso();
        assert!(parse_iso(&s).is_some());
        assert!(is_expired("2000-01-01T00:00:00Z"));
        assert!(!is_expired(&now_plus_secs(60)));
        assert!(seconds_until(&now_plus_secs(60)) > 0);
    }
}
