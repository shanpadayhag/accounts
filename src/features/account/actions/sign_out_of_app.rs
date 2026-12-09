use sqlx::PgPool;

use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::account::error::AccountError;
use crate::features::app_messages::actions::deliver_app_messages::DeliverAppMessages;
use crate::features::app_messages::actions::queue_app_messages::{
    AppMessageAudience, QueueAppMessages,
};
use crate::features::app_messages::entities::app_message::AppMessageKind;
use crate::features::client_grants::actions::list_client_grants::ListClientGrants;
use crate::features::security_log::actions::record_security_event::RecordSecurityEvent;
use crate::features::security_log::entities::security_event::{
    NewSecurityEvent, SecurityEventDetails, SecurityEventType,
};
use crate::features::sessions::entities::current_session::CurrentSession;
use crate::features::users::actions::find_user_by_id::FindUserById;

pub struct SignOutOfApp<'a> {
    db_pool: &'a PgPool,
    find_user_by_id: FindUserById,
    list_client_grants: ListClientGrants,
    queue_app_messages: QueueAppMessages,
    deliver_app_messages: DeliverAppMessages<'a>,
    record_security_event: RecordSecurityEvent,
}

impl<'a> SignOutOfApp<'a> {
    pub fn new(app_state: &'a AppState) -> Self {
        Self {
            db_pool: &app_state.db_pool,
            find_user_by_id: FindUserById::new(),
            list_client_grants: ListClientGrants::new(),
            queue_app_messages: QueueAppMessages::new(),
            deliver_app_messages: DeliverAppMessages::new(app_state),
            record_security_event: RecordSecurityEvent::new(),
        }
    }

    pub async fn execute(
        &self,
        current_session: CurrentSession,
        client_id: &str,
        request_context: &RequestContext,
    ) -> Result<String, AccountError> {
        let mut sign_out_transaction = self.db_pool.begin().await?;
        let signed_in_user = self
            .find_user_by_id
            .execute(&mut *sign_out_transaction, current_session.user_id)
            .await?
            .ok_or(AccountError::NotSignedIn)?;
        let granted_app = self
            .list_client_grants
            .execute(&mut *sign_out_transaction, signed_in_user.id)
            .await?
            .into_iter()
            .find(|client_grant| client_grant.client_id == client_id)
            .ok_or(AccountError::AppNotUsed)?;
        let queued_message_ids = self
            .queue_app_messages
            .execute(
                &mut sign_out_transaction,
                AppMessageAudience::OneApp(client_id),
                signed_in_user.id,
                AppMessageKind::Logout,
                None,
            )
            .await?;
        self.record_security_event
            .execute(
                &mut *sign_out_transaction,
                &NewSecurityEvent {
                    event_type: SecurityEventType::SessionRevoked,
                    subject_ref: Some(signed_in_user.security_ref),
                    client_ip: request_context.client_ip,
                    user_agent: request_context.user_agent.clone(),
                    details: SecurityEventDetails::default()
                        .with_text("reason", "signed_out_of_app")?
                        .with_text("client_id", client_id)?,
                },
            )
            .await?;
        sign_out_transaction.commit().await?;
        self.deliver_app_messages
            .deliver_now_or_leave_queued(&queued_message_ids)
            .await;
        Ok(granted_app.display_name)
    }
}
