//! Windows Hello / Passport verification through WinRT `UserConsentVerifier`.
//! Nothing biometric is stored by NEXLOCK; Windows owns the credential.

use windows::core::HSTRING;
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
};

/// True when Windows Hello is available and configured for the current user.
pub fn is_available() -> bool {
    let _ = unsafe { windows::Win32::System::Com::CoIncrementMTAUsage() };
    match UserConsentVerifier::CheckAvailabilityAsync().and_then(|op| op.get()) {
        Ok(a) => a == UserConsentVerifierAvailability::Available,
        Err(_) => false,
    }
}

/// Ask Windows to verify the user (face, fingerprint, or Hello PIN).
/// Returns true only when Windows reports `Verified`.
pub fn request_verification(message: &str) -> bool {
    let _ = unsafe { windows::Win32::System::Com::CoIncrementMTAUsage() };
    let text = HSTRING::from(message);
    match UserConsentVerifier::RequestVerificationAsync(&text).and_then(|op| op.get()) {
        Ok(r) => r == UserConsentVerificationResult::Verified,
        Err(_) => false,
    }
}
