use crate::core::security::constant_time::bytes_match;
use crate::core::security::opaque_token::hash_opaque_token;
use crate::features::clients::entities::brand_colors::BrandColors;

#[derive(Debug, Clone)]
pub struct Client {
    pub id: String,
    pub display_name: String,
    pub brand_colors: BrandColors,
    pub logo: String,
    pub secret_hash: Vec<u8>,
    pub live_previous_secret_hash: Option<Vec<u8>>,
    pub redirect_uris: Vec<String>,
    pub redirect_uri_patterns: Vec<String>,
    pub post_sign_out_uris: Vec<String>,
    pub backchannel_uri: String,
    pub is_retired: bool,
}

#[derive(Debug, Clone)]
pub struct ClientSettings {
    pub display_name: String,
    pub brand_colors: BrandColors,
    pub logo: String,
    pub redirect_uris: Vec<String>,
    pub redirect_uri_patterns: Vec<String>,
    pub post_sign_out_uris: Vec<String>,
    pub backchannel_uri: String,
}

impl Client {
    pub fn secret_matches(&self, presented_secret: &str) -> bool {
        let presented_hash = hash_opaque_token(presented_secret);
        let matches_current = bytes_match(&presented_hash, &self.secret_hash);
        let matches_previous = self
            .live_previous_secret_hash
            .as_ref()
            .is_some_and(|previous_hash| bytes_match(&presented_hash, previous_hash));
        matches_current | matches_previous
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_with(secret_hash: Vec<u8>) -> Client {
        Client {
            id: String::from("daibx"),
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
            secret_hash,
            live_previous_secret_hash: None,
            redirect_uris: Vec::new(),
            redirect_uri_patterns: Vec::new(),
            post_sign_out_uris: Vec::new(),
            backchannel_uri: String::from("https://dai-bx.vercel.app/backend/auth/backchannel"),
            is_retired: false,
        }
    }

    #[test]
    fn accepts_the_current_secret_and_refuses_others() {
        let client = client_with(hash_opaque_token("current-secret").to_vec());

        assert!(client.secret_matches("current-secret"));
        assert!(!client.secret_matches("other-secret"));
    }

    #[test]
    fn accepts_a_previous_secret_that_is_still_live() {
        let mut client = client_with(hash_opaque_token("new-secret").to_vec());
        client.live_previous_secret_hash = Some(hash_opaque_token("old-secret").to_vec());

        assert!(client.secret_matches("old-secret"));
        assert!(client.secret_matches("new-secret"));
    }
}
