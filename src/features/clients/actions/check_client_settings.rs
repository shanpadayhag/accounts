use crate::core::assets::has_client_logo;
use crate::features::clients::entities::client::ClientSettings;
use crate::features::clients::entities::redirect_uri_rule::{
    check_redirect_uri, check_redirect_uri_pattern,
};
use crate::features::clients::error::ClientError;

pub fn check_client_id(client_id: &str) -> Result<(), ClientError> {
    let client_id_bytes = client_id.as_bytes();
    let is_valid_id = (2..=40).contains(&client_id_bytes.len())
        && client_id_bytes[0].is_ascii_lowercase()
        && client_id_bytes.iter().all(|id_byte| {
            id_byte.is_ascii_lowercase() || id_byte.is_ascii_digit() || *id_byte == b'-'
        });
    if is_valid_id {
        Ok(())
    } else {
        Err(ClientError::InvalidId)
    }
}

pub fn check_client_settings(
    client_settings: ClientSettings,
) -> Result<ClientSettings, ClientError> {
    let display_name = client_settings.display_name.trim().to_owned();
    if !(1..=60).contains(&display_name.chars().count()) {
        return Err(ClientError::InvalidDisplayName);
    }
    if !has_client_logo(&client_settings.logo) {
        return Err(ClientError::UnknownLogo(client_settings.logo));
    }
    if client_settings.redirect_uris.is_empty() {
        return Err(ClientError::NoRedirectUri);
    }
    for redirect_uri in client_settings
        .redirect_uris
        .iter()
        .chain(&client_settings.post_sign_out_uris)
        .chain(std::iter::once(&client_settings.backchannel_uri))
    {
        check_redirect_uri(redirect_uri)?;
    }
    for redirect_uri_pattern in &client_settings.redirect_uri_patterns {
        check_redirect_uri_pattern(redirect_uri_pattern)?;
    }
    Ok(ClientSettings {
        display_name,
        brand_colors: client_settings.brand_colors.checked()?,
        ..client_settings
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::features::clients::entities::brand_colors::BrandColors;

    pub(crate) fn daibx_settings() -> ClientSettings {
        ClientSettings {
            display_name: String::from("DaiBX"),
            brand_colors: BrandColors {
                brand_light: String::from("#2456f0"),
                brand_ink_light: String::from("#ffffff"),
                brand_text_light: String::from("#2456f0"),
                brand_dark: String::from("#6b92ff"),
                brand_ink_dark: String::from("#050b1f"),
                brand_text_dark: String::from("#7d9fff"),
            },
            logo: String::from("daibx.svg"),
            redirect_uris: vec![String::from(
                "https://dai-bx.vercel.app/backend/auth/callback",
            )],
            redirect_uri_patterns: Vec::new(),
            post_sign_out_uris: vec![String::from("https://dai-bx.vercel.app/signed-out")],
            backchannel_uri: String::from("http://127.0.0.1:9/backend/auth/backchannel"),
        }
    }

    #[test]
    fn accepts_the_daibx_settings() {
        assert!(check_client_settings(daibx_settings()).is_ok());
    }

    #[test]
    fn refuses_a_logo_that_is_not_shipped() {
        let client_settings = ClientSettings {
            logo: String::from("unknown.svg"),
            ..daibx_settings()
        };

        assert!(matches!(
            check_client_settings(client_settings),
            Err(ClientError::UnknownLogo(_))
        ));
    }

    #[test]
    fn refuses_a_plain_http_backchannel() {
        let client_settings = ClientSettings {
            backchannel_uri: String::from("http://dai-bx.vercel.app/backend/auth/backchannel"),
            ..daibx_settings()
        };

        assert!(matches!(
            check_client_settings(client_settings),
            Err(ClientError::RedirectUri(_))
        ));
    }

    #[test]
    fn refuses_low_contrast_brand_colors() {
        let mut client_settings = daibx_settings();
        client_settings.brand_colors.brand_ink_light = String::from("#3a64f2");

        assert!(matches!(
            check_client_settings(client_settings),
            Err(ClientError::BrandColors(_))
        ));
    }

    #[test]
    fn checks_client_ids() {
        assert!(check_client_id("study-aid").is_ok());
        assert!(check_client_id("Study").is_err());
        assert!(check_client_id("1app").is_err());
        assert!(check_client_id("a").is_err());
    }
}
