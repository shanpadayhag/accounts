use serde_json::{Map, Value, json};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(type_name = "accounts.app_message_kind", rename_all = "snake_case")]
pub enum AppMessageKind {
    Logout,
    Erase,
}

pub const LOGOUT_TOKEN_TYPE: &str = "logout+jwt";
pub const LOGOUT_TOKEN_VALID_FOR_SECONDS: i64 = 2 * 60;
pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
pub const ACCOUNT_ERASED_EVENT_PATH: &str = "/events/account-erased";
pub const MAX_RETRY_DELAY_MINUTES: i32 = 60;
pub const GIVE_UP_AFTER_DAYS: i32 = 7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAppMessage {
    pub id: Uuid,
    pub client_id: String,
    pub kind: AppMessageKind,
    pub subject: Uuid,
    pub sid: Option<Uuid>,
    pub attempts: i32,
    pub backchannel_uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedAppMessage {
    pub id: Uuid,
    pub client_id: String,
    pub kind: AppMessageKind,
    pub attempts: i32,
    pub last_response_status: Option<i16>,
    pub created_at_utc: String,
    pub next_attempt_at_utc: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppMessageState {
    Pending,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOutcome {
    Delivered,
    Rejected,
    TryAgain,
}

pub fn delivery_outcome(response_status: Option<u16>) -> DeliveryOutcome {
    match response_status {
        Some(200..=299) => DeliveryOutcome::Delivered,
        Some(400) => DeliveryOutcome::Rejected,
        _ => DeliveryOutcome::TryAgain,
    }
}

pub fn retry_delay_minutes(attempts_so_far: i32) -> i32 {
    let doublings = u32::try_from(attempts_so_far.max(1) - 1).unwrap_or(0);
    2_i32
        .checked_pow(doublings)
        .unwrap_or(MAX_RETRY_DELAY_MINUTES)
        .min(MAX_RETRY_DELAY_MINUTES)
}

pub fn logout_token_claims(
    issuer: &str,
    pending_message: &PendingAppMessage,
    issued_at_unix_seconds: i64,
) -> Value {
    let event_name = match pending_message.kind {
        AppMessageKind::Logout => String::from(BACKCHANNEL_LOGOUT_EVENT),
        AppMessageKind::Erase => format!("{issuer}{ACCOUNT_ERASED_EVENT_PATH}"),
    };
    let mut events = Map::new();
    events.insert(event_name, json!({}));
    let mut claims = json!({
        "iss": issuer,
        "aud": pending_message.client_id,
        "iat": issued_at_unix_seconds,
        "exp": issued_at_unix_seconds + LOGOUT_TOKEN_VALID_FOR_SECONDS,
        "jti": pending_message.id.to_string(),
        "sub": pending_message.subject.to_string(),
        "events": events,
    });
    if let (AppMessageKind::Logout, Some(session_id)) = (pending_message.kind, pending_message.sid)
    {
        claims["sid"] = json!(session_id.to_string());
    }
    claims
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending_message(kind: AppMessageKind, sid: Option<Uuid>) -> PendingAppMessage {
        PendingAppMessage {
            id: Uuid::now_v7(),
            client_id: String::from("daibx"),
            kind,
            subject: Uuid::now_v7(),
            sid,
            attempts: 0,
            backchannel_uri: String::from("https://daibx.example.com/backend/auth/backchannel"),
        }
    }

    #[test]
    fn only_a_2xx_delivers_and_only_a_400_gives_up() {
        assert_eq!(delivery_outcome(Some(200)), DeliveryOutcome::Delivered);
        assert_eq!(delivery_outcome(Some(204)), DeliveryOutcome::Delivered);
        assert_eq!(delivery_outcome(Some(400)), DeliveryOutcome::Rejected);
        for retried_status in [Some(401), Some(404), Some(500), Some(503), Some(302), None] {
            assert_eq!(delivery_outcome(retried_status), DeliveryOutcome::TryAgain);
        }
    }

    #[test]
    fn waits_double_each_time_up_to_an_hour() {
        let delays: Vec<i32> = (1..=9).map(retry_delay_minutes).collect();

        assert_eq!(delays, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
        assert_eq!(retry_delay_minutes(0), 1);
        assert_eq!(retry_delay_minutes(i32::MAX), 60);
    }

    #[test]
    fn a_logout_token_names_the_session_and_the_logout_event() {
        let session_id = Uuid::now_v7();
        let message = pending_message(AppMessageKind::Logout, Some(session_id));

        let claims = logout_token_claims("https://accounts.example.com", &message, 1_800_000_000);

        assert_eq!(
            claims,
            json!({
                "iss": "https://accounts.example.com",
                "aud": "daibx",
                "iat": 1_800_000_000,
                "exp": 1_800_000_120,
                "jti": message.id.to_string(),
                "sub": message.subject.to_string(),
                "sid": session_id.to_string(),
                "events": { BACKCHANNEL_LOGOUT_EVENT: {} },
            })
        );
    }

    #[test]
    fn an_erase_token_has_the_accounts_event_and_no_session() {
        let message = pending_message(AppMessageKind::Erase, Some(Uuid::now_v7()));

        let claims = logout_token_claims("https://accounts.example.com", &message, 1_800_000_000);

        assert_eq!(
            claims["events"],
            json!({ "https://accounts.example.com/events/account-erased": {} })
        );
        assert!(claims.get("sid").is_none());
    }
}
