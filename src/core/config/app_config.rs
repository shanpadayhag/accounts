use std::env;

use lettre::Address;

use crate::core::config::origin_secret::{MIN_ORIGIN_SECRET_LENGTH, OriginSecret};
use crate::core::config::smtp_settings::{SmtpSettings, SmtpSettingsError};
use crate::core::security::id_token_keyring::{IdTokenKeyring, IdTokenKeyringError};
use crate::core::security::totp_secret_cipher::{TotpKeyring, TotpKeyringError};

pub const DEFAULT_HIBP_API_BASE_URL: &str = "https://api.pwnedpasswords.com";
pub const DEFAULT_TERMS_VERSION: &str = "2027-01";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deployment {
    Local,
    Dev,
    Prod,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub deployment: Deployment,
    pub database_url: String,
    pub app_origin: String,
    pub origin_secret: Option<OriginSecret>,
    pub totp_keyring: TotpKeyring,
    pub id_token_keyring: IdTokenKeyring,
    pub hibp_api_base_url: String,
    pub smtp_settings: SmtpSettings,
    pub open_signups: bool,
    pub terms_version: String,
    pub contact_email: String,
}

#[derive(Debug, thiserror::Error)]
pub enum AppConfigError {
    #[error("environment variable {0} must be set")]
    Missing(&'static str),
    #[error("DEPLOYMENT must be local, dev or prod")]
    InvalidDeployment,
    #[error("ORIGIN_SECRET must be at least {MIN_ORIGIN_SECRET_LENGTH} characters")]
    ShortOriginSecret,
    #[error("{0} is not a valid origin")]
    InvalidOrigin(String),
    #[error("CONTACT_EMAIL must be one email address")]
    InvalidContactEmail,
    #[error(transparent)]
    TotpKeyring(#[from] TotpKeyringError),
    #[error(transparent)]
    IdTokenKeyring(#[from] IdTokenKeyringError),
    #[error(transparent)]
    Smtp(#[from] SmtpSettingsError),
}

impl AppConfig {
    pub fn from_environment() -> Result<Self, AppConfigError> {
        let deployment = parse_deployment(&read_required_variable("DEPLOYMENT")?)?;
        Ok(Self {
            deployment,
            database_url: read_required_variable("DATABASE_URL")?,
            app_origin: parse_origin(&read_required_variable("APP_ORIGIN")?)?,
            origin_secret: parse_origin_secret(
                deployment,
                read_optional_variable("ORIGIN_SECRET"),
            )?,
            totp_keyring: TotpKeyring::parse(
                &read_required_variable("TOTP_KEYS")?,
                &read_required_variable("TOTP_KEY_CURRENT")?,
            )?,
            id_token_keyring: IdTokenKeyring::parse(
                &read_required_variable("ID_TOKEN_KEYS")?,
                &read_required_variable("ID_TOKEN_KEY_CURRENT")?,
            )?,
            hibp_api_base_url: read_optional_variable("HIBP_API_BASE_URL")
                .unwrap_or_else(|| String::from(DEFAULT_HIBP_API_BASE_URL)),
            smtp_settings: SmtpSettings::from_variables(|variable_name| {
                env::var(variable_name).ok()
            })?,
            open_signups: read_optional_variable("OPEN_SIGNUPS")
                .is_some_and(|open_signups| open_signups.trim() == "true"),
            terms_version: read_optional_variable("TERMS_VERSION")
                .unwrap_or_else(|| String::from(DEFAULT_TERMS_VERSION)),
            contact_email: parse_contact_email(&read_required_variable("CONTACT_EMAIL")?)?,
        })
    }

    pub fn issuer(&self) -> &str {
        &self.app_origin
    }
}

pub fn parse_deployment(deployment_text: &str) -> Result<Deployment, AppConfigError> {
    match deployment_text.trim() {
        "local" => Ok(Deployment::Local),
        "dev" => Ok(Deployment::Dev),
        "prod" => Ok(Deployment::Prod),
        _ => Err(AppConfigError::InvalidDeployment),
    }
}

pub fn parse_origin_secret(
    deployment: Deployment,
    origin_secret_text: Option<String>,
) -> Result<Option<OriginSecret>, AppConfigError> {
    match origin_secret_text {
        Some(origin_secret_text) => OriginSecret::new(origin_secret_text)
            .map(Some)
            .ok_or(AppConfigError::ShortOriginSecret),
        None if deployment == Deployment::Local => Ok(None),
        None => Err(AppConfigError::Missing("ORIGIN_SECRET")),
    }
}

pub fn parse_origin(origin_text: &str) -> Result<String, AppConfigError> {
    let trimmed_origin = origin_text.trim();
    let host_and_rest = trimmed_origin
        .strip_prefix("https://")
        .or_else(|| trimmed_origin.strip_prefix("http://"));
    match host_and_rest {
        Some(host) if !host.is_empty() && !host.contains(['/', '*', '?', '#', '@']) => {
            Ok(trimmed_origin.to_owned())
        }
        _ => Err(AppConfigError::InvalidOrigin(trimmed_origin.to_owned())),
    }
}

pub fn parse_contact_email(contact_email_text: &str) -> Result<String, AppConfigError> {
    contact_email_text
        .trim()
        .parse::<Address>()
        .map(|contact_address| contact_address.to_string())
        .map_err(|_| AppConfigError::InvalidContactEmail)
}

fn read_optional_variable(variable_name: &str) -> Option<String> {
    env::var(variable_name)
        .ok()
        .filter(|variable_value| !variable_value.trim().is_empty())
}

fn read_required_variable(variable_name: &'static str) -> Result<String, AppConfigError> {
    read_optional_variable(variable_name).ok_or(AppConfigError::Missing(variable_name))
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use crate::core::config::smtp_settings::SmtpSecurity;

    pub fn test_app_config() -> AppConfig {
        AppConfig {
            deployment: Deployment::Local,
            database_url: String::from("postgres://unused"),
            app_origin: String::from("http://localhost:9123"),
            origin_secret: None,
            totp_keyring: TotpKeyring::parse(
                "v1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                "v1",
            )
            .expect("test TOTP keyring should parse"),
            id_token_keyring: IdTokenKeyring::parse(
                "k1:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "k1",
            )
            .expect("test ID token keyring should parse"),
            hibp_api_base_url: String::from("http://127.0.0.1:9"),
            smtp_settings: SmtpSettings {
                host: String::from("127.0.0.1"),
                port: 1025,
                security: SmtpSecurity::Plain,
                credentials: None,
                mail_from: "Accounts <no-reply@accounts.test>"
                    .parse()
                    .expect("test sender should parse"),
            },
            open_signups: false,
            terms_version: String::from("test-terms-1"),
            contact_email: String::from("owner@accounts.test"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_three_deployments_and_refuses_others() {
        assert_eq!(parse_deployment("prod").ok(), Some(Deployment::Prod));
        assert_eq!(parse_deployment(" dev ").ok(), Some(Deployment::Dev));
        assert_eq!(parse_deployment("local").ok(), Some(Deployment::Local));
        assert!(parse_deployment("production").is_err());
    }

    #[test]
    fn needs_an_origin_secret_everywhere_but_on_a_laptop() {
        let long_secret = || Some("s".repeat(MIN_ORIGIN_SECRET_LENGTH));

        assert!(matches!(
            parse_origin_secret(Deployment::Local, None),
            Ok(None)
        ));
        assert!(matches!(
            parse_origin_secret(Deployment::Prod, long_secret()),
            Ok(Some(_))
        ));
        assert!(matches!(
            parse_origin_secret(Deployment::Dev, None),
            Err(AppConfigError::Missing("ORIGIN_SECRET"))
        ));
        assert!(matches!(
            parse_origin_secret(Deployment::Prod, Some(String::from("short"))),
            Err(AppConfigError::ShortOriginSecret)
        ));
    }

    #[test]
    fn accepts_one_contact_address_and_refuses_anything_else() {
        assert_eq!(
            parse_contact_email(" owner@accounts.test ").expect("should parse"),
            "owner@accounts.test"
        );
        assert!(parse_contact_email("owner").is_err());
        assert!(parse_contact_email("Owner <owner@accounts.test>").is_err());
    }

    #[test]
    fn accepts_an_http_or_https_origin_without_a_path() {
        assert_eq!(
            parse_origin(" https://accounts.vercel.app ").expect("should parse"),
            "https://accounts.vercel.app"
        );
        assert!(parse_origin("http://localhost:9123").is_ok());
    }

    #[test]
    fn refuses_an_origin_with_a_path_wildcard_or_no_scheme() {
        assert!(parse_origin("https://accounts.vercel.app/").is_err());
        assert!(parse_origin("https://*.vercel.app").is_err());
        assert!(parse_origin("accounts.vercel.app").is_err());
        assert!(parse_origin("https://").is_err());
    }
}
