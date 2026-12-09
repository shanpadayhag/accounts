use data_encoding::BASE64;
use serde::Deserialize;
use zeroize::Zeroizing;

const AUTHORIZATION_CODE_GRANT: &str = "authorization_code";

#[derive(Debug, Default, Deserialize)]
pub struct TokenForm {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCredentials {
    pub client_id: String,
    pub client_secret: Zeroizing<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeGrant {
    pub code: String,
    pub redirect_uri: String,
    pub code_verifier: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRequestRefusal {
    InvalidRequest,
    UnsupportedGrantType,
}

pub fn parse_basic_credentials(authorization_header: &str) -> Option<ClientCredentials> {
    let (scheme, encoded_credentials) = authorization_header.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded_credentials =
        Zeroizing::new(BASE64.decode(encoded_credentials.trim().as_bytes()).ok()?);
    let credentials_text = std::str::from_utf8(&decoded_credentials).ok()?;
    let (client_id, client_secret) = credentials_text.split_once(':')?;
    if client_id.is_empty() || client_secret.is_empty() {
        return None;
    }
    Some(ClientCredentials {
        client_id: client_id.to_owned(),
        client_secret: Zeroizing::new(client_secret.to_owned()),
    })
}

pub fn check_token_form(
    token_form: TokenForm,
    authenticated_client_id: &str,
) -> Result<CodeGrant, TokenRequestRefusal> {
    if token_form.client_secret.is_some()
        || token_form
            .client_id
            .as_deref()
            .is_some_and(|client_id| client_id != authenticated_client_id)
    {
        return Err(TokenRequestRefusal::InvalidRequest);
    }
    match token_form.grant_type.as_deref() {
        Some(AUTHORIZATION_CODE_GRANT) => {}
        Some(_) => return Err(TokenRequestRefusal::UnsupportedGrantType),
        None => return Err(TokenRequestRefusal::InvalidRequest),
    }
    let non_empty = |field: Option<String>| field.filter(|value| !value.is_empty());
    match (
        non_empty(token_form.code),
        non_empty(token_form.redirect_uri),
        non_empty(token_form.code_verifier),
    ) {
        (Some(code), Some(redirect_uri), Some(code_verifier)) => Ok(CodeGrant {
            code,
            redirect_uri,
            code_verifier,
        }),
        _ => Err(TokenRequestRefusal::InvalidRequest),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic_header(credentials: &str) -> String {
        format!("Basic {}", BASE64.encode(credentials.as_bytes()))
    }

    fn complete_form() -> TokenForm {
        TokenForm {
            grant_type: Some(String::from("authorization_code")),
            code: Some(String::from("the-code")),
            redirect_uri: Some(String::from("https://daibx.example.com/auth/callback")),
            code_verifier: Some(String::from("the-verifier")),
            ..TokenForm::default()
        }
    }

    #[test]
    fn reads_basic_credentials() {
        let credentials =
            parse_basic_credentials(&basic_header("daibx:s3cret:with-colon")).expect("credentials");

        assert_eq!(credentials.client_id, "daibx");
        assert_eq!(credentials.client_secret.as_str(), "s3cret:with-colon");
        assert!(
            parse_basic_credentials(&basic_header("daibx:s3cret").replace("Basic", "basic"))
                .is_some()
        );
    }

    #[test]
    fn refuses_other_schemes_and_malformed_credentials() {
        assert_eq!(parse_basic_credentials("Bearer abc"), None);
        assert_eq!(parse_basic_credentials("Basic not-base64!"), None);
        assert_eq!(parse_basic_credentials(&basic_header("no-colon")), None);
        assert_eq!(parse_basic_credentials(&basic_header(":secret")), None);
        assert_eq!(parse_basic_credentials(&basic_header("daibx:")), None);
    }

    #[test]
    fn accepts_a_complete_code_grant() {
        assert_eq!(
            check_token_form(complete_form(), "daibx"),
            Ok(CodeGrant {
                code: String::from("the-code"),
                redirect_uri: String::from("https://daibx.example.com/auth/callback"),
                code_verifier: String::from("the-verifier"),
            })
        );
    }

    #[test]
    fn refuses_other_grants_missing_fields_and_secrets_in_the_body() {
        let other_grant = TokenForm {
            grant_type: Some(String::from("refresh_token")),
            ..complete_form()
        };
        let missing_verifier = TokenForm {
            code_verifier: None,
            ..complete_form()
        };
        let secret_in_body = TokenForm {
            client_secret: Some(String::from("s3cret")),
            ..complete_form()
        };
        let other_client = TokenForm {
            client_id: Some(String::from("study-aid")),
            ..complete_form()
        };

        assert_eq!(
            check_token_form(other_grant, "daibx"),
            Err(TokenRequestRefusal::UnsupportedGrantType)
        );
        assert_eq!(
            check_token_form(missing_verifier, "daibx"),
            Err(TokenRequestRefusal::InvalidRequest)
        );
        assert_eq!(
            check_token_form(secret_in_body, "daibx"),
            Err(TokenRequestRefusal::InvalidRequest)
        );
        assert_eq!(
            check_token_form(other_client, "daibx"),
            Err(TokenRequestRefusal::InvalidRequest)
        );
    }
}
