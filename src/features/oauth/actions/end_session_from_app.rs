use sqlx::PgPool;

use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::app_messages::actions::deliver_app_messages::DeliverAppMessages;
use crate::features::app_messages::actions::queue_app_messages::{
    AppMessageAudience, QueueAppMessages,
};
use crate::features::app_messages::entities::app_message::AppMessageKind;
use crate::features::oauth::error::OAuthError;
use crate::features::security_log::actions::record_security_event::RecordSecurityEvent;
use crate::features::security_log::entities::security_event::{
    NewSecurityEvent, SecurityEventDetails, SecurityEventType,
};
use crate::features::sessions::actions::revoke_session::RevokeSession;
use crate::features::sessions::entities::session::{ActiveSession, RevokedReason};

pub struct EndSessionFromApp<'a> {
    db_pool: &'a PgPool,
    revoke_session: RevokeSession,
    queue_app_messages: QueueAppMessages,
    deliver_app_messages: DeliverAppMessages<'a>,
    record_security_event: RecordSecurityEvent,
}

impl<'a> EndSessionFromApp<'a> {
    pub fn new(app_state: &'a AppState) -> Self {
        Self {
            db_pool: &app_state.db_pool,
            revoke_session: RevokeSession::new(),
            queue_app_messages: QueueAppMessages::new(),
            deliver_app_messages: DeliverAppMessages::new(app_state),
            record_security_event: RecordSecurityEvent::new(),
        }
    }

    pub async fn execute(
        &self,
        active_session: &ActiveSession,
        requesting_client_id: &str,
        request_context: &RequestContext,
    ) -> Result<(), OAuthError> {
        let mut end_transaction = self.db_pool.begin().await?;
        self.revoke_session
            .execute(
                &mut *end_transaction,
                active_session.session_id,
                RevokedReason::EndedFromApp,
            )
            .await?;
        let queued_message_ids = self
            .queue_app_messages
            .execute(
                &mut end_transaction,
                AppMessageAudience::EveryGrantedAppExcept(requesting_client_id),
                active_session.user_id,
                AppMessageKind::Logout,
                Some(active_session.session_id),
            )
            .await?;
        self.record_security_event
            .execute(
                &mut *end_transaction,
                &NewSecurityEvent {
                    event_type: SecurityEventType::SessionRevoked,
                    subject_ref: Some(active_session.security_ref),
                    client_ip: request_context.client_ip,
                    user_agent: request_context.user_agent.clone(),
                    details: SecurityEventDetails::default()
                        .with_text("reason", RevokedReason::EndedFromApp.as_str())?
                        .with_text("client_id", requesting_client_id)?,
                },
            )
            .await?;
        end_transaction.commit().await?;
        self.deliver_app_messages
            .deliver_now_or_leave_queued(&queued_message_ids)
            .await;
        Ok(())
    }
}
