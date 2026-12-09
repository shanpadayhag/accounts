use serde_json::{Value, json};
use uuid::Uuid;

pub const ID_TOKEN_VALID_FOR_SECONDS: i64 = 5 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdTokenSubject<'a> {
    pub issuer: &'a str,
    pub user_id: Uuid,
    pub client_id: &'a str,
    pub auth_time_unix_seconds: i64,
    pub nonce: &'a str,
    pub session_id: Uuid,
    pub name: &'a str,
    pub email: &'a str,
    pub is_email_verified: bool,
}

pub fn id_token_claims(
    id_token_subject: &IdTokenSubject<'_>,
    issued_at_unix_seconds: i64,
) -> Value {
    json!({
        "iss": id_token_subject.issuer,
        "sub": id_token_subject.user_id.to_string(),
        "aud": id_token_subject.client_id,
        "azp": id_token_subject.client_id,
        "iat": issued_at_unix_seconds,
        "exp": issued_at_unix_seconds + ID_TOKEN_VALID_FOR_SECONDS,
        "auth_time": id_token_subject.auth_time_unix_seconds,
        "nonce": id_token_subject.nonce,
        "sid": id_token_subject.session_id.to_string(),
        "name": id_token_subject.name,
        "email": id_token_subject.email,
        "email_verified": id_token_subject.is_email_verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carries_every_claim_and_expires_five_minutes_after_issue() {
        let user_id = Uuid::now_v7();
        let session_id = Uuid::now_v7();
        let claims = id_token_claims(
            &IdTokenSubject {
                issuer: "https://accounts.example.com",
                user_id,
                client_id: "daibx",
                auth_time_unix_seconds: 1_800_000_000,
                nonce: "nonce-456",
                session_id,
                name: "Ana Reyes",
                email: "ana@example.com",
                is_email_verified: true,
            },
            1_800_000_100,
        );

        assert_eq!(
            claims,
            json!({
                "iss": "https://accounts.example.com",
                "sub": user_id.to_string(),
                "aud": "daibx",
                "azp": "daibx",
                "iat": 1_800_000_100,
                "exp": 1_800_000_400,
                "auth_time": 1_800_000_000,
                "nonce": "nonce-456",
                "sid": session_id.to_string(),
                "name": "Ana Reyes",
                "email": "ana@example.com",
                "email_verified": true,
            })
        );
    }
}
