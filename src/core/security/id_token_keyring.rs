use std::fmt;

use data_encoding::BASE64;
use p256::ecdsa::SigningKey;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::core::security::es256_jwt::{PublishedKey, public_jwk, sign_es256_jwt};

#[derive(Clone)]
pub struct IdTokenKeyring {
    signing_keys: Vec<(String, SigningKey)>,
    current_key_index: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum IdTokenKeyringError {
    #[error(
        "ID token key entry {0:?} must look like <kid>:<base64 of a 32-byte P-256 private key>"
    )]
    MalformedEntry(String),
    #[error("ID token key {0:?} appears more than once")]
    DuplicateKeyId(String),
    #[error("current ID token key {0:?} is not in the keyring")]
    MissingCurrentKey(String),
}

impl fmt::Debug for IdTokenKeyring {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdTokenKeyring")
            .field(
                "key_ids",
                &self
                    .signing_keys
                    .iter()
                    .map(|(key_id, _)| key_id)
                    .collect::<Vec<_>>(),
            )
            .field("current_key_index", &self.current_key_index)
            .finish()
    }
}

impl IdTokenKeyring {
    pub fn parse(keys_text: &str, current_key_id: &str) -> Result<Self, IdTokenKeyringError> {
        let mut signing_keys: Vec<(String, SigningKey)> = Vec::new();
        for key_entry in keys_text
            .split(',')
            .map(str::trim)
            .filter(|key_entry| !key_entry.is_empty())
        {
            let (key_id, signing_key) = parse_key_entry(key_entry)?;
            if signing_keys
                .iter()
                .any(|(listed_id, _)| *listed_id == key_id)
            {
                return Err(IdTokenKeyringError::DuplicateKeyId(key_id));
            }
            signing_keys.push((key_id, signing_key));
        }
        let current_key_index = signing_keys
            .iter()
            .position(|(key_id, _)| key_id == current_key_id.trim())
            .ok_or_else(|| IdTokenKeyringError::MissingCurrentKey(current_key_id.to_owned()))?;
        Ok(Self {
            signing_keys,
            current_key_index,
        })
    }

    pub fn sign(&self, token_type: &str, claims: &Value) -> String {
        let (key_id, signing_key) = &self.signing_keys[self.current_key_index];
        sign_es256_jwt(signing_key, key_id, token_type, claims)
    }

    pub fn published_keys(&self) -> Vec<PublishedKey> {
        self.signing_keys
            .iter()
            .map(|(key_id, signing_key)| PublishedKey {
                key_id: key_id.clone(),
                verifying_key: *signing_key.verifying_key(),
            })
            .collect()
    }

    pub fn jwks(&self) -> Value {
        json!({
            "keys": self.published_keys().iter().map(public_jwk).collect::<Vec<_>>(),
        })
    }
}

fn parse_key_entry(key_entry: &str) -> Result<(String, SigningKey), IdTokenKeyringError> {
    let malformed = || IdTokenKeyringError::MalformedEntry(redact_key_entry(key_entry));
    let (key_id, encoded_key) = key_entry.split_once(':').ok_or_else(malformed)?;
    let is_valid_key_id = (1..=32).contains(&key_id.len())
        && key_id
            .bytes()
            .all(|id_byte| id_byte.is_ascii_alphanumeric() || id_byte == b'-');
    if !is_valid_key_id {
        return Err(malformed());
    }
    let key_bytes = Zeroizing::new(
        BASE64
            .decode(encoded_key.trim().as_bytes())
            .map_err(|_| malformed())?,
    );
    let signing_key = SigningKey::from_slice(&key_bytes).map_err(|_| malformed())?;
    Ok((key_id.to_owned(), signing_key))
}

fn redact_key_entry(key_entry: &str) -> String {
    match key_entry.split_once(':') {
        Some((key_id, _)) => format!("{key_id}:<redacted>"),
        None => String::from("<redacted>"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::security::es256_jwt::verify_es256_jwt;

    const OLD_KEY: &str = "k1:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const NEW_KEY: &str = "k2:AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

    #[test]
    fn signs_with_the_current_key_and_publishes_every_key() {
        let keyring = IdTokenKeyring::parse(&format!("{OLD_KEY},{NEW_KEY}"), "k2")
            .expect("the keyring should parse");

        let token = keyring.sign("JWT", &json!({ "sub": "abc" }));

        let header_part = token.split('.').next().expect("the token has a header");
        let header: Value = serde_json::from_slice(
            &data_encoding::BASE64URL_NOPAD
                .decode(header_part.as_bytes())
                .expect("the header is base64url"),
        )
        .expect("the header is JSON");
        assert_eq!(header["kid"], "k2");
        assert_eq!(keyring.jwks()["keys"].as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn keeps_verifying_tokens_from_the_old_key_while_it_is_listed() {
        let before_rotation = IdTokenKeyring::parse(OLD_KEY, "k1").expect("should parse");
        let old_token = before_rotation.sign("JWT", &json!({ "sub": "abc" }));

        let after_rotation =
            IdTokenKeyring::parse(&format!("{OLD_KEY},{NEW_KEY}"), "k2").expect("should parse");
        let after_old_key_removed = IdTokenKeyring::parse(NEW_KEY, "k2").expect("should parse");

        assert!(verify_es256_jwt(&old_token, &after_rotation.published_keys()).is_ok());
        assert!(verify_es256_jwt(&old_token, &after_old_key_removed.published_keys()).is_err());
    }

    #[test]
    fn refuses_malformed_duplicate_or_missing_current_keys() {
        assert!(IdTokenKeyring::parse("k1:not-base64", "k1").is_err());
        assert!(IdTokenKeyring::parse("k1:AQID", "k1").is_err());
        assert!(IdTokenKeyring::parse(&format!("{OLD_KEY},{OLD_KEY}"), "k1").is_err());
        assert!(IdTokenKeyring::parse(OLD_KEY, "k2").is_err());
    }

    #[test]
    fn never_prints_key_material() {
        let keyring = IdTokenKeyring::parse(OLD_KEY, "k1").expect("should parse");
        let debug_text = format!("{keyring:?}");

        assert!(debug_text.contains("k1"));
        assert!(!debug_text.contains("AQEB"));
        let malformed_error = IdTokenKeyring::parse("k1:AQEBnot", "k1")
            .expect_err("the entry is malformed")
            .to_string();
        assert!(!malformed_error.contains("AQEB"));
    }
}
