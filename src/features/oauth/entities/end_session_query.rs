use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use crate::core::security::es256_jwt::{PublishedKey, verify_es256_jwt};

#[derive(Debug, Default, Deserialize)]
pub struct EndSessionQuery {
    pub id_token_hint: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndSessionHint {
    pub client_id: String,
    pub user_id: Uuid,
    pub session_id: Uuid,
}

pub fn read_id_token_hint(
    id_token_hint: &str,
    published_keys: &[PublishedKey],
    issuer: &str,
) -> Option<EndSessionHint> {
    let claims = verify_es256_jwt(id_token_hint, published_keys).ok()?;
    if claims.get("iss").and_then(Value::as_str) != Some(issuer) {
        return None;
    }
    let read_uuid = |claim_name: &str| {
        claims
            .get(claim_name)
            .and_then(Value::as_str)
            .and_then(|claim_text| Uuid::parse_str(claim_text).ok())
    };
    Some(EndSessionHint {
        client_id: claims.get("aud").and_then(Value::as_str)?.to_owned(),
        user_id: read_uuid("sub")?,
        session_id: read_uuid("sid")?,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::core::security::id_token_keyring::IdTokenKeyring;

    const ISSUER: &str = "https://accounts.example.com";

    fn keyring(key_text: &str) -> IdTokenKeyring {
        IdTokenKeyring::parse(key_text, "k1").expect("the keyring should parse")
    }

    fn signed_hint(keyring: &IdTokenKeyring, claims: &Value) -> String {
        keyring.sign("JWT", claims)
    }

    #[test]
    fn reads_the_app_person_and_session_even_after_the_token_expired() {
        let keyring = keyring("k1:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=");
        let user_id = Uuid::now_v7();
        let session_id = Uuid::now_v7();
        let hint = signed_hint(
            &keyring,
            &json!({ "iss": ISSUER, "aud": "daibx", "sub": user_id.to_string(), "sid": session_id.to_string(), "exp": 1 }),
        );

        assert_eq!(
            read_id_token_hint(&hint, &keyring.published_keys(), ISSUER),
            Some(EndSessionHint {
                client_id: String::from("daibx"),
                user_id,
                session_id,
            })
        );
    }

    #[test]
    fn refuses_another_issuer_another_key_or_missing_claims() {
        let keyring = keyring("k1:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=");
        let other_keyring = keyring_with_other_key();
        let complete_claims = json!({ "iss": ISSUER, "aud": "daibx", "sub": Uuid::now_v7().to_string(), "sid": Uuid::now_v7().to_string() });
        let mut other_issuer_claims = complete_claims.clone();
        other_issuer_claims["iss"] = json!("https://elsewhere.example.com");
        let mut no_session_claims = complete_claims.clone();
        no_session_claims
            .as_object_mut()
            .map(|claims| claims.remove("sid"));
        let published_keys = keyring.published_keys();

        assert_eq!(
            read_id_token_hint(
                &signed_hint(&keyring, &other_issuer_claims),
                &published_keys,
                ISSUER
            ),
            None
        );
        assert_eq!(
            read_id_token_hint(
                &signed_hint(&keyring, &no_session_claims),
                &published_keys,
                ISSUER
            ),
            None
        );
        assert_eq!(
            read_id_token_hint(
                &signed_hint(&other_keyring, &complete_claims),
                &published_keys,
                ISSUER
            ),
            None
        );
        assert_eq!(
            read_id_token_hint("not.a.token", &published_keys, ISSUER),
            None
        );
    }

    fn keyring_with_other_key() -> IdTokenKeyring {
        keyring("k1:AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=")
    }
}
