use sqlx::PgPool;
use zeroize::Zeroizing;

use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::account::actions::check_current_password::CheckCurrentPassword;
use crate::features::account::error::AccountError;
use crate::features::app_messages::actions::deliver_app_messages::DeliverAppMessages;
use crate::features::app_messages::actions::queue_app_messages::{
    AppMessageAudience, QueueAppMessages,
};
use crate::features::app_messages::entities::app_message::AppMessageKind;
use crate::features::known_browsers::actions::forget_known_browsers::ForgetKnownBrowsers;
use crate::features::remembered_devices::actions::forget_remembered_devices::ForgetRememberedDevices;
use crate::features::security_log::actions::record_security_event::RecordSecurityEvent;
use crate::features::security_log::entities::security_event::{
    NewSecurityEvent, SecurityEventDetails, SecurityEventType,
};
use crate::features::sessions::actions::revoke_all_sessions::RevokeAllSessions;
use crate::features::sessions::entities::current_session::CurrentSession;
use crate::features::sessions::entities::session::RevokedReason;
use crate::features::users::actions::find_user_by_id::FindUserById;

pub struct EndAllSessions<'a> {
    db_pool: &'a PgPool,
    find_user_by_id: FindUserById,
    check_current_password: CheckCurrentPassword<'a>,
    revoke_all_sessions: RevokeAllSessions,
    forget_remembered_devices: ForgetRememberedDevices,
    forget_known_browsers: ForgetKnownBrowsers,
    record_security_event: RecordSecurityEvent,
    queue_app_messages: QueueAppMessages,
    deliver_app_messages: DeliverAppMessages<'a>,
}

impl<'a> EndAllSessions<'a> {
    pub fn new(app_state: &'a AppState) -> Self {
        Self {
            db_pool: &app_state.db_pool,
            find_user_by_id: FindUserById::new(),
            check_current_password: CheckCurrentPassword::new(&app_state.db_pool),
            revoke_all_sessions: RevokeAllSessions::new(),
            forget_remembered_devices: ForgetRememberedDevices::new(),
            forget_known_browsers: ForgetKnownBrowsers::new(),
            record_security_event: RecordSecurityEvent::new(),
            queue_app_messages: QueueAppMessages::new(),
            deliver_app_messages: DeliverAppMessages::new(app_state),
        }
    }

    pub async fn execute(
        &self,
        current_session: CurrentSession,
        password: Zeroizing<String>,
        request_context: &RequestContext,
    ) -> Result<(), AccountError> {
        let signed_in_user = self
            .find_user_by_id
            .execute(self.db_pool, current_session.user_id)
            .await?
            .ok_or(AccountError::NotSignedIn)?;
        let is_current_password = self
            .check_current_password
            .execute(&signed_in_user, password, request_context)
            .await?;
        if !is_current_password {
            return Err(AccountError::WrongPassword);
        }
        let mut sign_out_transaction = self.db_pool.begin().await?;
        let ended_session_count = self
            .revoke_all_sessions
            .execute(
                &mut *sign_out_transaction,
                current_session.user_id,
                RevokedReason::SignedOutEverywhere,
            )
            .await?;
        let forgotten_device_count = self
            .forget_remembered_devices
            .execute(&mut *sign_out_transaction, current_session.user_id)
            .await?;
        self.forget_known_browsers
            .execute(&mut *sign_out_transaction, current_session.user_id)
            .await?;
        self.record_security_event
            .execute(
                &mut *sign_out_transaction,
                &NewSecurityEvent {
                    event_type: SecurityEventType::SignedOutEverywhere,
                    subject_ref: Some(signed_in_user.security_ref),
                    client_ip: request_context.client_ip,
                    user_agent: request_context.user_agent.clone(),
                    details: SecurityEventDetails::default()
                        .with_number("ended_session_count", count_as_i64(ended_session_count))?
                        .with_number(
                            "forgotten_device_count",
                            count_as_i64(forgotten_device_count),
                        )?,
                },
            )
            .await?;
        let queued_message_ids = self
            .queue_app_messages
            .execute(
                &mut sign_out_transaction,
                AppMessageAudience::EveryGrantedApp,
                current_session.user_id,
                AppMessageKind::Logout,
                None,
            )
            .await?;
        sign_out_transaction.commit().await?;
        self.deliver_app_messages
            .deliver_now_or_leave_queued(&queued_message_ids)
            .await;
        Ok(())
    }
}

fn count_as_i64(row_count: u64) -> i64 {
    i64::try_from(row_count).unwrap_or(i64::MAX)
}
