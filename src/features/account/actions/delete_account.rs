use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::account::actions::confirm_identity::{
    ConfirmIdentity, ConfirmedIdentity, IdentityProof,
};
use crate::features::account::entities::account_profile::ACCOUNT_DELETION_CONFIRMATION;
use crate::features::account::error::AccountError;
use crate::features::app_messages::actions::deliver_app_messages::DeliverAppMessages;
use crate::features::app_messages::actions::queue_app_messages::{
    AppMessageAudience, QueueAppMessages,
};
use crate::features::app_messages::entities::app_message::AppMessageKind;
use crate::features::security_log::actions::record_security_event::RecordSecurityEvent;
use crate::features::security_log::entities::security_event::{
    NewSecurityEvent, SecurityEventDetails, SecurityEventType,
};
use crate::features::sessions::entities::current_session::CurrentSession;
use crate::features::users::actions::delete_user::DeleteUser;

pub struct DeleteAccount<'a> {
    confirm_identity: ConfirmIdentity<'a>,
    delete_user: DeleteUser,
    queue_app_messages: QueueAppMessages,
    deliver_app_messages: DeliverAppMessages<'a>,
    record_security_event: RecordSecurityEvent,
}

impl<'a> DeleteAccount<'a> {
    pub fn new(app_state: &'a AppState) -> Self {
        Self {
            confirm_identity: ConfirmIdentity::new(app_state),
            delete_user: DeleteUser::new(),
            queue_app_messages: QueueAppMessages::new(),
            deliver_app_messages: DeliverAppMessages::new(app_state),
            record_security_event: RecordSecurityEvent::new(),
        }
    }

    pub async fn execute(
        &self,
        current_session: CurrentSession,
        identity_proof: IdentityProof<'_>,
        confirmation_text: &str,
        request_context: &RequestContext,
    ) -> Result<(), AccountError> {
        if confirmation_text.trim() != ACCOUNT_DELETION_CONFIRMATION {
            return Err(AccountError::WrongConfirmation);
        }
        let ConfirmedIdentity {
            signed_in_user: deleted_user,
            transaction: mut delete_transaction,
        } = self
            .confirm_identity
            .execute(current_session, identity_proof, request_context)
            .await?;
        self.record_security_event
            .execute(
                &mut *delete_transaction,
                &NewSecurityEvent {
                    event_type: SecurityEventType::AccountDeleted,
                    subject_ref: Some(deleted_user.security_ref),
                    client_ip: request_context.client_ip,
                    user_agent: request_context.user_agent.clone(),
                    details: SecurityEventDetails::default(),
                },
            )
            .await?;
        let queued_message_ids = self
            .queue_app_messages
            .execute(
                &mut delete_transaction,
                AppMessageAudience::EveryGrantedApp,
                deleted_user.id,
                AppMessageKind::Erase,
                None,
            )
            .await?;
        self.delete_user
            .execute(&mut *delete_transaction, deleted_user.id)
            .await?;
        delete_transaction.commit().await?;
        tracing::info!(security_ref = %deleted_user.security_ref, "account deleted");
        self.deliver_app_messages
            .deliver_now_or_leave_queued(&queued_message_ids)
            .await;
        Ok(())
    }
}
