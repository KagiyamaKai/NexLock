pub mod smtp;
pub mod templates;

pub use smtp::{
    load_smtp_config, public_smtp_settings, save_smtp_settings, send_email, send_and_record,
    smtp_configured, EmailSendOutcome, SmtpConfig,
};
