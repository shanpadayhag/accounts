use uuid::Uuid;
use zeroize::Zeroizing;

pub const AUTHORIZATION_CODE_VALID_FOR_SECONDS: i64 = 60;

pub struct IssuedAuthorizationCode {
    pub code: Zeroizing<String>,
    pub client_id: String,
    pub redirect_uri: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: String,
    pub nonce: String,
    pub code_challenge: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeOwner {
    pub user_id: Uuid,
    pub security_ref: Uuid,
}

const MIN_VERIFIER_LENGTH: usize = 43;
const MAX_VERIFIER_LENGTH: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAuthorizationCode {
    pub id: Uuid,
    pub client_id: String,
    pub user_id: Uuid,
    pub accounts_session_id: Uuid,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub nonce: String,
    pub auth_time_unix_seconds: i64,
    pub is_used: bool,
    pub is_expired: bool,
    pub is_session_live: bool,
}

pub fn verifier_matches_challenge(code_verifier: &str, code_challenge: &str) -> bool {
    use data_encoding::BASE64URL_NOPAD;
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;

    let is_well_formed = (MIN_VERIFIER_LENGTH..=MAX_VERIFIER_LENGTH).contains(&code_verifier.len())
        && code_verifier.bytes().all(|verifier_byte| {
            verifier_byte.is_ascii_alphanumeric()
                || matches!(verifier_byte, b'-' | b'.' | b'_' | b'~')
        });
    if !is_well_formed {
        return false;
    }
    let computed_challenge = BASE64URL_NOPAD.encode(&Sha256::digest(code_verifier.as_bytes()));
    computed_challenge
        .as_bytes()
        .ct_eq(code_challenge.as_bytes())
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_7636_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const RFC_7636_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    #[test]
    fn matches_the_rfc_7636_example() {
        assert!(verifier_matches_challenge(
            RFC_7636_VERIFIER,
            RFC_7636_CHALLENGE
        ));
    }

    #[test]
    fn refuses_another_verifier_or_a_malformed_one() {
        assert!(!verifier_matches_challenge(
            &RFC_7636_VERIFIER.replace('d', "e"),
            RFC_7636_CHALLENGE
        ));
        assert!(!verifier_matches_challenge("short", RFC_7636_CHALLENGE));
        assert!(!verifier_matches_challenge(
            &"a".repeat(129),
            RFC_7636_CHALLENGE
        ));
        assert!(!verifier_matches_challenge(
            &format!("{RFC_7636_VERIFIER} "),
            RFC_7636_CHALLENGE
        ));
        assert!(!verifier_matches_challenge(
            RFC_7636_CHALLENGE,
            RFC_7636_CHALLENGE
        ));
    }
}
