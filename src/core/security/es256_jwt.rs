use data_encoding::BASE64URL_NOPAD;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde_json::{Map, Value, json};

const ES256: &str = "ES256";
const P256_COORDINATE_BYTE_COUNT: usize = 32;
const UNCOMPRESSED_POINT_TAG: u8 = 0x04;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwtError {
    #[error("token is not three base64url parts")]
    Malformed,
    #[error("token header must name alg ES256")]
    WrongAlgorithm,
    #[error("token header must carry a kid")]
    MissingKeyId,
    #[error("token kid is not a published key")]
    UnknownKeyId,
    #[error("token signature does not verify")]
    BadSignature,
    #[error("token has expired")]
    Expired,
    #[error("token is missing the {0} claim")]
    MissingClaim(&'static str),
}

#[derive(Debug, Clone)]
pub struct PublishedKey {
    pub key_id: String,
    pub verifying_key: VerifyingKey,
}

pub fn sign_es256_jwt(
    signing_key: &SigningKey,
    key_id: &str,
    token_type: &str,
    claims: &Value,
) -> String {
    let header = json!({ "alg": ES256, "typ": token_type, "kid": key_id });
    let signing_input = format!(
        "{}.{}",
        BASE64URL_NOPAD.encode(header.to_string().as_bytes()),
        BASE64URL_NOPAD.encode(claims.to_string().as_bytes()),
    );
    let signature: Signature = signing_key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        BASE64URL_NOPAD.encode(&signature.to_bytes())
    )
}

pub fn verify_es256_jwt(
    token: &str,
    published_keys: &[PublishedKey],
) -> Result<Map<String, Value>, JwtError> {
    let mut token_parts = token.split('.');
    let (Some(encoded_header), Some(encoded_claims), Some(encoded_signature), None) = (
        token_parts.next(),
        token_parts.next(),
        token_parts.next(),
        token_parts.next(),
    ) else {
        return Err(JwtError::Malformed);
    };
    let header = decode_json_object(encoded_header)?;
    if header.get("alg").and_then(Value::as_str) != Some(ES256) {
        return Err(JwtError::WrongAlgorithm);
    }
    let key_id = header
        .get("kid")
        .and_then(Value::as_str)
        .ok_or(JwtError::MissingKeyId)?;
    let published_key = published_keys
        .iter()
        .find(|published_key| published_key.key_id == key_id)
        .ok_or(JwtError::UnknownKeyId)?;
    let signature_bytes = BASE64URL_NOPAD
        .decode(encoded_signature.as_bytes())
        .map_err(|_| JwtError::Malformed)?;
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| JwtError::BadSignature)?;
    let signing_input = &token[..encoded_header.len() + 1 + encoded_claims.len()];
    published_key
        .verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| JwtError::BadSignature)?;
    decode_json_object(encoded_claims)
}

pub fn check_not_expired(
    claims: &Map<String, Value>,
    now_unix_seconds: u64,
    allowed_skew_seconds: u64,
) -> Result<(), JwtError> {
    let expires_at = claims
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or(JwtError::MissingClaim("exp"))?;
    if now_unix_seconds > expires_at.saturating_add(allowed_skew_seconds) {
        return Err(JwtError::Expired);
    }
    Ok(())
}

pub fn public_jwk(published_key: &PublishedKey) -> Value {
    let public_point = published_key.verifying_key.to_sec1_point(false);
    json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": ES256,
        "use": "sig",
        "kid": published_key.key_id,
        "x": public_point.x().map(|x_bytes| BASE64URL_NOPAD.encode(x_bytes)),
        "y": public_point.y().map(|y_bytes| BASE64URL_NOPAD.encode(y_bytes)),
    })
}

pub fn published_key_from_jwk(jwk: &Value) -> Option<PublishedKey> {
    if jwk.get("kty")?.as_str()? != "EC" || jwk.get("crv")?.as_str()? != "P-256" {
        return None;
    }
    let x_bytes = BASE64URL_NOPAD
        .decode(jwk.get("x")?.as_str()?.as_bytes())
        .ok()?;
    let y_bytes = BASE64URL_NOPAD
        .decode(jwk.get("y")?.as_str()?.as_bytes())
        .ok()?;
    if x_bytes.len() != P256_COORDINATE_BYTE_COUNT || y_bytes.len() != P256_COORDINATE_BYTE_COUNT {
        return None;
    }
    let mut point_bytes = Vec::with_capacity(1 + 2 * P256_COORDINATE_BYTE_COUNT);
    point_bytes.push(UNCOMPRESSED_POINT_TAG);
    point_bytes.extend_from_slice(&x_bytes);
    point_bytes.extend_from_slice(&y_bytes);
    Some(PublishedKey {
        key_id: jwk.get("kid")?.as_str()?.to_owned(),
        verifying_key: VerifyingKey::from_sec1_bytes(&point_bytes).ok()?,
    })
}

fn decode_json_object(encoded_part: &str) -> Result<Map<String, Value>, JwtError> {
    let decoded_bytes = BASE64URL_NOPAD
        .decode(encoded_part.as_bytes())
        .map_err(|_| JwtError::Malformed)?;
    match serde_json::from_slice(&decoded_bytes) {
        Ok(Value::Object(json_object)) => Ok(json_object),
        _ => Err(JwtError::Malformed),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn test_signing_key(seed_byte: u8) -> SigningKey {
        SigningKey::from_slice(&[seed_byte; 32]).expect("a constant scalar is a valid key")
    }

    fn published(key_id: &str, signing_key: &SigningKey) -> PublishedKey {
        PublishedKey {
            key_id: key_id.to_owned(),
            verifying_key: *signing_key.verifying_key(),
        }
    }

    fn encode_part(json_value: &Value) -> String {
        BASE64URL_NOPAD.encode(json_value.to_string().as_bytes())
    }

    #[test]
    fn verifies_what_it_signed_and_returns_the_claims() {
        let signing_key = test_signing_key(7);
        let token = sign_es256_jwt(
            &signing_key,
            "k1",
            "JWT",
            &json!({ "sub": "abc", "exp": 10 }),
        );

        let claims = verify_es256_jwt(&token, &[published("k1", &signing_key)])
            .expect("the token should verify");

        assert_eq!(claims["sub"], "abc");
    }

    #[test]
    fn refuses_alg_none() {
        let signing_key = test_signing_key(7);
        let token = format!(
            "{}.{}.",
            encode_part(&json!({ "alg": "none", "kid": "k1" })),
            encode_part(&json!({ "sub": "abc" })),
        );

        assert_eq!(
            verify_es256_jwt(&token, &[published("k1", &signing_key)]),
            Err(JwtError::WrongAlgorithm)
        );
    }

    #[test]
    fn refuses_hs256() {
        let signing_key = test_signing_key(7);
        let token = format!(
            "{}.{}.c2lnbmF0dXJl",
            encode_part(&json!({ "alg": "HS256", "kid": "k1" })),
            encode_part(&json!({ "sub": "abc" })),
        );

        assert_eq!(
            verify_es256_jwt(&token, &[published("k1", &signing_key)]),
            Err(JwtError::WrongAlgorithm)
        );
    }

    #[test]
    fn refuses_a_missing_kid() {
        let signing_key = test_signing_key(7);
        let signing_input = format!(
            "{}.{}",
            encode_part(&json!({ "alg": "ES256" })),
            encode_part(&json!({ "sub": "abc" })),
        );
        let signature: Signature = signing_key.sign(signing_input.as_bytes());
        let token = format!(
            "{signing_input}.{}",
            BASE64URL_NOPAD.encode(&signature.to_bytes())
        );

        assert_eq!(
            verify_es256_jwt(&token, &[published("k1", &signing_key)]),
            Err(JwtError::MissingKeyId)
        );
    }

    #[test]
    fn refuses_an_unknown_kid() {
        let signing_key = test_signing_key(7);
        let token = sign_es256_jwt(&signing_key, "k9", "JWT", &json!({ "sub": "abc" }));

        assert_eq!(
            verify_es256_jwt(&token, &[published("k1", &signing_key)]),
            Err(JwtError::UnknownKeyId)
        );
    }

    #[test]
    fn refuses_a_signature_from_another_key() {
        let token = sign_es256_jwt(&test_signing_key(8), "k1", "JWT", &json!({ "sub": "abc" }));

        assert_eq!(
            verify_es256_jwt(&token, &[published("k1", &test_signing_key(7))]),
            Err(JwtError::BadSignature)
        );
    }

    #[test]
    fn refuses_tampered_claims() {
        let signing_key = test_signing_key(7);
        let token = sign_es256_jwt(&signing_key, "k1", "JWT", &json!({ "sub": "abc" }));
        let token_parts: Vec<&str> = token.split('.').collect();
        let tampered_token = format!(
            "{}.{}.{}",
            token_parts[0],
            encode_part(&json!({ "sub": "someone-else" })),
            token_parts[2]
        );

        assert_eq!(
            verify_es256_jwt(&tampered_token, &[published("k1", &signing_key)]),
            Err(JwtError::BadSignature)
        );
    }

    #[test]
    fn refuses_a_token_past_its_expiry_and_the_skew() {
        let claims = Map::from_iter([(String::from("exp"), json!(1_000))]);

        assert!(check_not_expired(&claims, 1_060, 60).is_ok());
        assert_eq!(
            check_not_expired(&claims, 1_061, 60),
            Err(JwtError::Expired)
        );
        assert_eq!(
            check_not_expired(&Map::new(), 0, 60),
            Err(JwtError::MissingClaim("exp"))
        );
    }

    #[test]
    fn round_trips_a_key_through_its_jwk() {
        let signing_key = test_signing_key(7);
        let jwk = public_jwk(&published("k1", &signing_key));
        let token = sign_es256_jwt(&signing_key, "k1", "JWT", &json!({ "sub": "abc" }));

        let key_from_jwk = published_key_from_jwk(&jwk).expect("the JWK should parse");

        assert_eq!(jwk["kty"], "EC");
        assert!(jwk.get("d").is_none());
        assert!(verify_es256_jwt(&token, &[key_from_jwk]).is_ok());
    }
}
