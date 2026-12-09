use serde::Deserialize;

use crate::features::authorization_requests::entities::authorization_request::NewAuthorizationRequest;
use crate::features::clients::entities::client::Client;
use crate::features::clients::entities::redirect_uri_rule::redirect_uri_is_registered;

const MAX_STATE_OR_NONCE_CHARACTERS: usize = 512;
const CODE_CHALLENGE_LENGTH: usize = 43;

#[derive(Debug, Default, Deserialize)]
pub struct AuthorizeQuery {
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub response_type: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthorizeRefusal {
    UnknownApp,
    UnregisteredRedirect,
    MissingPkce,
    RedirectWithError {
        redirect_uri: String,
        error_code: &'static str,
        state: Option<String>,
    },
}

pub fn check_authorize_query(
    authorize_query: &AuthorizeQuery,
    client: Option<&Client>,
    allows_redirect_patterns: bool,
) -> Result<NewAuthorizationRequest, AuthorizeRefusal> {
    let Some(client) = client.filter(|found_client| !found_client.is_retired) else {
        return Err(AuthorizeRefusal::UnknownApp);
    };
    let registered_patterns: &[String] = if allows_redirect_patterns {
        &client.redirect_uri_patterns
    } else {
        &[]
    };
    let Some(redirect_uri) = authorize_query
        .redirect_uri
        .as_deref()
        .filter(|redirect_uri| {
            redirect_uri_is_registered(redirect_uri, &client.redirect_uris, registered_patterns)
        })
    else {
        return Err(AuthorizeRefusal::UnregisteredRedirect);
    };
    let Some(code_challenge) = authorize_query
        .code_challenge
        .as_deref()
        .filter(|code_challenge| is_s256_challenge(code_challenge))
        .filter(|_| authorize_query.code_challenge_method.as_deref() == Some("S256"))
    else {
        return Err(AuthorizeRefusal::MissingPkce);
    };
    let state = authorize_query
        .state
        .as_deref()
        .filter(|state| is_bounded_text(state));
    let redirect_with = |error_code: &'static str| AuthorizeRefusal::RedirectWithError {
        redirect_uri: redirect_uri.to_owned(),
        error_code,
        state: state.map(str::to_owned),
    };
    if authorize_query.response_type.as_deref() != Some("code") {
        return Err(redirect_with("unsupported_response_type"));
    }
    let asks_for_openid = authorize_query
        .scope
        .as_deref()
        .is_some_and(|scope| scope.split(' ').any(|scope_value| scope_value == "openid"));
    if !asks_for_openid {
        return Err(redirect_with("invalid_scope"));
    }
    let (Some(state), Some(nonce)) = (
        state,
        authorize_query
            .nonce
            .as_deref()
            .filter(|nonce| is_bounded_text(nonce)),
    ) else {
        return Err(redirect_with("invalid_request"));
    };
    Ok(NewAuthorizationRequest {
        client_id: client.id.clone(),
        redirect_uri: redirect_uri.to_owned(),
        state: state.to_owned(),
        nonce: nonce.to_owned(),
        code_challenge: code_challenge.to_owned(),
    })
}

fn is_s256_challenge(code_challenge: &str) -> bool {
    code_challenge.len() == CODE_CHALLENGE_LENGTH
        && code_challenge.bytes().all(|challenge_byte| {
            challenge_byte.is_ascii_alphanumeric() || matches!(challenge_byte, b'-' | b'_')
        })
}

fn is_bounded_text(query_text: &str) -> bool {
    let character_count = query_text.chars().count();
    (1..=MAX_STATE_OR_NONCE_CHARACTERS).contains(&character_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::clients::entities::brand_colors::BrandColors;

    const CALLBACK: &str = "https://dai-bx.vercel.app/backend/auth/callback";
    const PREVIEW_CALLBACK: &str =
        "https://dai-bx-web-abc123-shans-projects-a71057cb.vercel.app/backend/auth/callback";
    const CODE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn daibx_client() -> Client {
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
            secret_hash: vec![0; 32],
            live_previous_secret_hash: None,
            redirect_uris: vec![String::from(CALLBACK)],
            redirect_uri_patterns: vec![String::from(
                "https://dai-bx-web-*-shans-projects-a71057cb.vercel.app/backend/auth/callback",
            )],
            post_sign_out_uris: Vec::new(),
            backchannel_uri: String::from("https://dai-bx.vercel.app/backend/auth/backchannel"),
            is_retired: false,
        }
    }

    fn good_query() -> AuthorizeQuery {
        AuthorizeQuery {
            client_id: Some(String::from("daibx")),
            redirect_uri: Some(String::from(CALLBACK)),
            response_type: Some(String::from("code")),
            scope: Some(String::from("openid profile email")),
            state: Some(String::from("state-123")),
            nonce: Some(String::from("nonce-456")),
            code_challenge: Some(String::from(CODE_CHALLENGE)),
            code_challenge_method: Some(String::from("S256")),
        }
    }

    fn redirect_error(error_code: &'static str, state: Option<&str>) -> AuthorizeRefusal {
        AuthorizeRefusal::RedirectWithError {
            redirect_uri: String::from(CALLBACK),
            error_code,
            state: state.map(str::to_owned),
        }
    }

    #[test]
    fn accepts_a_complete_query() {
        let new_request = check_authorize_query(&good_query(), Some(&daibx_client()), false)
            .expect("the query is complete");

        assert_eq!(new_request.client_id, "daibx");
        assert_eq!(new_request.redirect_uri, CALLBACK);
        assert_eq!(new_request.code_challenge, CODE_CHALLENGE);
    }

    #[test]
    fn shows_the_error_page_for_an_unknown_or_retired_app() {
        let retired_client = Client {
            is_retired: true,
            ..daibx_client()
        };

        assert_eq!(
            check_authorize_query(&good_query(), None, false),
            Err(AuthorizeRefusal::UnknownApp)
        );
        assert_eq!(
            check_authorize_query(&good_query(), Some(&retired_client), false),
            Err(AuthorizeRefusal::UnknownApp)
        );
    }

    #[test]
    fn shows_the_error_page_for_a_redirect_that_is_not_registered_exactly() {
        for near_miss in [
            format!("{CALLBACK}/"),
            format!("{CALLBACK}/extra"),
            CALLBACK.replace("callback", "Callback"),
            String::from("https://evil.example/backend/auth/callback"),
        ] {
            let query = AuthorizeQuery {
                redirect_uri: Some(near_miss.clone()),
                ..good_query()
            };
            assert_eq!(
                check_authorize_query(&query, Some(&daibx_client()), true),
                Err(AuthorizeRefusal::UnregisteredRedirect),
                "{near_miss}"
            );
        }
        let missing_query = AuthorizeQuery {
            redirect_uri: None,
            ..good_query()
        };
        assert_eq!(
            check_authorize_query(&missing_query, Some(&daibx_client()), true),
            Err(AuthorizeRefusal::UnregisteredRedirect)
        );
    }

    #[test]
    fn matches_preview_addresses_only_where_patterns_are_allowed() {
        let preview_query = AuthorizeQuery {
            redirect_uri: Some(String::from(PREVIEW_CALLBACK)),
            ..good_query()
        };

        assert!(check_authorize_query(&preview_query, Some(&daibx_client()), true).is_ok());
        assert_eq!(
            check_authorize_query(&preview_query, Some(&daibx_client()), false),
            Err(AuthorizeRefusal::UnregisteredRedirect)
        );
    }

    #[test]
    fn shows_the_error_page_without_s256_pkce() {
        for (code_challenge, code_challenge_method) in [
            (None, Some("S256")),
            (Some(CODE_CHALLENGE), None),
            (Some(CODE_CHALLENGE), Some("plain")),
            (Some("too-short"), Some("S256")),
            (
                Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM"),
                Some("S256"),
            ),
        ] {
            let query = AuthorizeQuery {
                code_challenge: code_challenge.map(str::to_owned),
                code_challenge_method: code_challenge_method.map(str::to_owned),
                ..good_query()
            };
            assert_eq!(
                check_authorize_query(&query, Some(&daibx_client()), false),
                Err(AuthorizeRefusal::MissingPkce)
            );
        }
    }

    #[test]
    fn redirects_other_mistakes_back_to_the_app_with_the_state() {
        let cases = [
            (
                AuthorizeQuery {
                    response_type: Some(String::from("token")),
                    ..good_query()
                },
                redirect_error("unsupported_response_type", Some("state-123")),
            ),
            (
                AuthorizeQuery {
                    scope: Some(String::from("profile openidx")),
                    ..good_query()
                },
                redirect_error("invalid_scope", Some("state-123")),
            ),
            (
                AuthorizeQuery {
                    nonce: None,
                    ..good_query()
                },
                redirect_error("invalid_request", Some("state-123")),
            ),
            (
                AuthorizeQuery {
                    state: None,
                    ..good_query()
                },
                redirect_error("invalid_request", None),
            ),
            (
                AuthorizeQuery {
                    state: Some("s".repeat(513)),
                    ..good_query()
                },
                redirect_error("invalid_request", None),
            ),
        ];

        for (query, expected_refusal) in cases {
            assert_eq!(
                check_authorize_query(&query, Some(&daibx_client()), false),
                Err(expected_refusal)
            );
        }
    }
}
