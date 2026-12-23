export interface SmtpPreset {
  id: string;
  label: string;
  host: string;
  port: number;
  tlsMode: "tls" | "starttls";
  tip: string;
}

export const SMTP_PRESETS: SmtpPreset[] = [
  {
    id: "gmail",
    label: "Gmail",
    host: "smtp.gmail.com",
    port: 465,
    tlsMode: "tls",
    tip: "Enable 2-Step Verification and create a 16-character Google App Password.",
  },
  {
    id: "outlook",
    label: "Outlook / Hotmail",
    host: "smtp-mail.outlook.com",
    port: 587,
    tlsMode: "starttls",
    tip: "Use your Microsoft account email and an App Password if 2FA is enabled.",
  },
  {
    id: "yahoo",
    label: "Yahoo",
    host: "smtp.mail.yahoo.com",
    port: 465,
    tlsMode: "tls",
    tip: "Generate a Yahoo App Password under Account Security.",
  },
  {
    id: "brevo",
    label: "Brevo",
    host: "smtp-relay.brevo.com",
    port: 587,
    tlsMode: "starttls",
    tip: "Use your Brevo SMTP login and SMTP key (not your account password).",
  },
];
