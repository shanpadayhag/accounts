use sqlx::PgPool;

use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::app_messages::actions::deliver_app_messages::DeliverAppMessages;
use crate::features::app_messages::actions::queue_app_messages::{
    AppMessageAudience, QueueAppMessages,
};
use crate::features::app_messages::entities::app_message::AppMessageKind;
use crate::features::auth::error::AuthError;
use crate::features::security_log::actions::record_security_event::RecordSecurityEvent;
use crate::features::security_log::entities::security_event::{
    NewSecurityEvent, SecurityEventDetails, SecurityEventType,
};
use crate::features::sessions::actions::revoke_session::RevokeSession;
use crate::features::sessions::entities::current_session::CurrentSession;
use crate::features::sessions::entities::session::RevokedReason;
use crate::features::users::actions::find_user_by_id::FindUserById;

pub struct SignOut<'a> {
    db_pool: &'a PgPool,
    revoke_session: RevokeSession,
    find_user_by_id: FindUserById,
    record_security_event: RecordSecurityEvent,
    queue_app_messages: QueueAppMessages,
    deliver_app_messages: DeliverAppMessages<'a>,
}

impl<'a> SignOut<'a> {
    pub fn new(app_state: &'a AppState) -> Self {
        Self {
            db_pool: &app_state.db_pool,
            revoke_session: RevokeSession::new(),
            find_user_by_id: FindUserById::new(),
            record_security_event: RecordSecurityEvent::new(),
            queue_app_messages: QueueAppMessages::new(),
            deliver_app_messages: DeliverAppMessages::new(app_state),
        }
    }

    pub async fn execute(
        &self,
        current_session: CurrentSession,
        request_context: &RequestContext,
    ) -> Result<(), AuthError> {
        let mut sign_out_transaction = self.db_pool.begin().await?;
        self.revoke_session
            .execute(
                &mut *sign_out_transaction,
                current_session.session_id,
                RevokedReason::SignedOut,
            )
            .await?;
        let signed_out_user = self
            .find_user_by_id
            .execute(&mut *sign_out_transaction, current_session.user_id)
            .await?;
        self.record_security_event
            .execute(
                &mut *sign_out_transaction,
                &NewSecurityEvent {
                    event_type: SecurityEventType::SessionRevoked,
                    subject_ref: signed_out_user.map(|found_user| found_user.security_ref),
                    client_ip: request_context.client_ip,
                    user_agent: request_context.user_agent.clone(),
                    details: SecurityEventDetails::default()
                        .with_text("reason", RevokedReason::SignedOut.as_str())?,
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
                Some(current_session.session_id),
            )
            .await?;
        sign_out_transaction.commit().await?;
        self.deliver_app_messages
            .deliver_now_or_leave_queued(&queued_message_ids)
            .await;
        Ok(())
    }
}
