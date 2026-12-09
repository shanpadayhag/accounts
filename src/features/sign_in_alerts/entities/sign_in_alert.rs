use std::time::Duration;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use uuid::Uuid;

pub const RECOVERY_CODE_SIGN_IN_METHOD: &str = "recovery_code";
pub const SIGN_IN_ALERT_RUN_BUDGET: Duration = Duration::from_secs(20);
pub const SIGN_IN_ALERT_RETRY_AFTER_SECONDS: i64 = 60;
pub const SIGN_IN_ALERT_RETRY_WINDOW_SECONDS: i64 = 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewSignInAlert<'a> {
    pub user_id: Uuid,
    pub user_agent: Option<&'a str>,
    pub sign_in_method: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueSignInAlert {
    pub id: Uuid,
    pub recipient: String,
    pub security_ref: Uuid,
    pub user_agent: Option<String>,
    pub sign_in_method: String,
    pub signed_in_unix_millis: i64,
    pub is_past_retry_window: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SignInAlertTally {
    pub sent_count: u32,
    pub retry_count: u32,
    pub dropped_count: u32,
}

pub fn describe_sign_in_time(signed_in_unix_millis: i64) -> String {
    let signed_in_moment = Timestamp::from_millisecond(signed_in_unix_millis)
        .expect("a stored sign-in time is within the supported range")
        .to_zoned(TimeZone::UTC);
    format!(
        "{} (UTC)",
        signed_in_moment.strftime("%a, %-d %b %Y, %-I:%M %p")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGNED_IN_UNIX_MILLIS: i64 = 1_795_009_260_000;

    #[test]
    fn describes_the_time_in_utc() {
        assert_eq!(
            describe_sign_in_time(SIGNED_IN_UNIX_MILLIS),
            "Wed, 18 Nov 2026, 1:41 PM (UTC)"
        );
    }
}
