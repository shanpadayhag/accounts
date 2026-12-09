use uuid::Uuid;

use crate::core::utc_instant::UtcInstant;
use crate::features::client_grants::entities::client_grant::ClientGrant;
use crate::features::sessions::entities::session_summary::SessionSummary;
use crate::features::sign_in_alerts::entities::sign_in_device::describe_user_agent;

const PHONE_SYSTEMS: [&str; 2] = ["iOS", "Android"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRow {
    pub session_id: Uuid,
    pub label: String,
    pub last_active: String,
    pub is_this_browser: bool,
    pub is_phone: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRow {
    pub client_id: String,
    pub display_name: String,
    pub logo: String,
    pub first_used: String,
    pub last_used: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountNotice {
    NameSaved,
    EmailLinkSent,
    EmailChanged,
    PasswordChanged,
    AuthenticatorReplaced,
    RecoveryCodesSaved,
    DeviceSignedOut,
    AppSignedOut,
}

impl AccountNotice {
    pub fn from_key(notice_key: &str) -> Option<Self> {
        Some(match notice_key {
            "name" => AccountNotice::NameSaved,
            "email-link" => AccountNotice::EmailLinkSent,
            "email" => AccountNotice::EmailChanged,
            "password" => AccountNotice::PasswordChanged,
            "authenticator" => AccountNotice::AuthenticatorReplaced,
            "recovery-codes" => AccountNotice::RecoveryCodesSaved,
            "device" => AccountNotice::DeviceSignedOut,
            "app" => AccountNotice::AppSignedOut,
            _ => return None,
        })
    }

    pub fn key(self) -> &'static str {
        match self {
            AccountNotice::NameSaved => "name",
            AccountNotice::EmailLinkSent => "email-link",
            AccountNotice::EmailChanged => "email",
            AccountNotice::PasswordChanged => "password",
            AccountNotice::AuthenticatorReplaced => "authenticator",
            AccountNotice::RecoveryCodesSaved => "recovery-codes",
            AccountNotice::DeviceSignedOut => "device",
            AccountNotice::AppSignedOut => "app",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            AccountNotice::NameSaved => "Name saved. Apps show it from your next sign-in.",
            AccountNotice::EmailLinkSent => {
                "If that address can be used, a confirmation link is on its way to it. Nothing changes until you open it."
            }
            AccountNotice::EmailChanged => {
                "Email changed. Sign in with the new address from now on."
            }
            AccountNotice::PasswordChanged => {
                "Password changed. Your other devices are signed out, in every app."
            }
            AccountNotice::AuthenticatorReplaced => {
                "Authenticator replaced. Your old app's codes no longer work, and your other devices are signed out."
            }
            AccountNotice::RecoveryCodesSaved => {
                "New recovery codes saved. Your old ones no longer work."
            }
            AccountNotice::DeviceSignedOut => {
                "That device is signed out, here and in the apps it opened."
            }
            AccountNotice::AppSignedOut => "Signed out of that app on every device.",
        }
    }
}

pub fn notice_location(account_notice: AccountNotice) -> String {
    format!("/account?notice={}", account_notice.key())
}

pub fn device_rows(
    session_summaries: &[SessionSummary],
    this_session_id: Uuid,
    now: UtcInstant,
) -> Vec<DeviceRow> {
    session_summaries
        .iter()
        .map(|session_summary| {
            let label = describe_user_agent(session_summary.user_agent.as_deref());
            let is_this_browser = session_summary.id == this_session_id;
            let last_active = if is_this_browser {
                String::from("active now")
            } else {
                UtcInstant::parse(&session_summary.last_seen_at).map_or_else(
                    || String::from("active recently"),
                    |last_seen_at| format!("active {}", last_seen_at.days_ago_label(now)),
                )
            };
            DeviceRow {
                session_id: session_summary.id,
                is_phone: PHONE_SYSTEMS
                    .iter()
                    .any(|phone_system| label.ends_with(phone_system)),
                label,
                last_active,
                is_this_browser,
            }
        })
        .collect()
}

pub fn app_rows(client_grants: &[ClientGrant], now: UtcInstant) -> Vec<AppRow> {
    client_grants
        .iter()
        .map(|client_grant| AppRow {
            client_id: client_grant.client_id.clone(),
            display_name: client_grant.display_name.clone(),
            logo: client_grant.logo.clone(),
            first_used: client_grant.first_used_at.day_label(),
            last_used: client_grant.last_used_at.days_ago_label(now),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(user_agent: &str, last_seen_at: &str) -> SessionSummary {
        SessionSummary {
            id: Uuid::now_v7(),
            created_at: String::from("2026-12-01T08:00:00Z"),
            last_seen_at: last_seen_at.to_owned(),
            user_agent: Some(user_agent.to_owned()),
        }
    }

    #[test]
    fn marks_this_browser_and_says_when_the_others_were_active() {
        let now = UtcInstant::parse("2026-12-08T10:00:00Z").expect("a valid instant");
        let laptop = summary(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
            "2026-12-08T09:59:00Z",
        );
        let phone = summary(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
            "2026-12-06T09:00:00Z",
        );

        let rows = device_rows(&[laptop.clone(), phone], laptop.id, now);

        assert_eq!(rows[0].label, "Safari on macOS");
        assert_eq!(rows[0].last_active, "active now");
        assert!(rows[0].is_this_browser && !rows[0].is_phone);
        assert_eq!(rows[1].label, "Safari on iOS");
        assert_eq!(rows[1].last_active, "active 2 days ago");
        assert!(!rows[1].is_this_browser && rows[1].is_phone);
    }

    #[test]
    fn shows_first_use_as_a_date_and_last_use_relatively() {
        let now = UtcInstant::parse("2026-12-08T10:00:00Z").expect("a valid instant");
        let client_grant = ClientGrant {
            client_id: String::from("daibx"),
            display_name: String::from("DaiBX"),
            logo: String::from("daibx.svg"),
            first_used_at: UtcInstant::parse("2026-10-23T10:00:00Z").expect("a valid instant"),
            last_used_at: UtcInstant::parse("2026-12-08T08:00:00Z").expect("a valid instant"),
        };

        let rows = app_rows(&[client_grant], now);

        assert_eq!(
            (rows[0].first_used.as_str(), rows[0].last_used.as_str()),
            ("23 Oct 2026", "today")
        );
    }

    #[test]
    fn reads_back_every_notice_key_and_ignores_others() {
        for account_notice in [
            AccountNotice::NameSaved,
            AccountNotice::EmailLinkSent,
            AccountNotice::EmailChanged,
            AccountNotice::PasswordChanged,
            AccountNotice::AuthenticatorReplaced,
            AccountNotice::RecoveryCodesSaved,
            AccountNotice::DeviceSignedOut,
            AccountNotice::AppSignedOut,
        ] {
            assert_eq!(
                AccountNotice::from_key(account_notice.key()),
                Some(account_notice)
            );
        }
        assert_eq!(AccountNotice::from_key("<script>"), None);
    }
}
