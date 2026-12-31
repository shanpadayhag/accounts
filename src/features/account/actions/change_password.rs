use zeroize::Zeroizing;

use crate::core::request_context::RequestContext;
use crate::core::security::password_hash::hash_password;
use crate::core::state::AppState;
use crate::features::account::actions::confirm_identity::{
    ConfirmIdentity, ConfirmedIdentity, IdentityProof,
};
use crate::features::account::error::AccountError;
use crate::features::app_messages::actions::deliver_app_messages::DeliverAppMessages;
use crate::features::app_messages::actions::queue_app_messages::{
    AppMessageAudience, QueueAppMessages,
};
use crate::features::app_messages::entities::app_message::AppMessageKind;
use crate::features::password_policy::actions::check_new_password::CheckNewPassword;
use crate::features::password_policy::entities::new_password::PasswordContext;
use crate::features::security_log::actions::record_security_event::RecordSecurityEvent;
use crate::features::security_log::entities::security_event::{
    NewSecurityEvent, SecurityEventDetails, SecurityEventType,
};
use crate::features::sessions::actions::revoke_other_sessions::RevokeOtherSessions;
use crate::features::sessions::entities::current_session::CurrentSession;
use crate::features::sessions::entities::session::RevokedReason;
use crate::features::users::actions::update_password_hash::UpdatePasswordHash;

pub struct PasswordChange<'a> {
    pub identity_proof: IdentityProof<'a>,
    pub new_password: Zeroizing<String>,
}

pub struct ChangePassword<'a> {
    confirm_identity: ConfirmIdentity<'a>,
    check_new_password: CheckNewPassword<'a>,
    update_password_hash: UpdatePasswordHash,
    revoke_other_sessions: RevokeOtherSessions,
    queue_app_messages: QueueAppMessages,
    deliver_app_messages: DeliverAppMessages<'a>,
    record_security_event: RecordSecurityEvent,
}

impl<'a> ChangePassword<'a> {
    pub fn new(app_state: &'a AppState) -> Self {
        Self {
            confirm_identity: ConfirmIdentity::new(app_state),
            check_new_password: CheckNewPassword::new(
                &app_state.http_client,
                &app_state.app_config.hibp_api_base_url,
            ),
            update_password_hash: UpdatePasswordHash::new(),
            revoke_other_sessions: RevokeOtherSessions::new(),
            queue_app_messages: QueueAppMessages::new(),
            deliver_app_messages: DeliverAppMessages::new(app_state),
            record_security_event: RecordSecurityEvent::new(),
        }
    }

    pub async fn execute(
        &self,
        current_session: CurrentSession,
        password_change: PasswordChange<'_>,
        request_context: &RequestContext,
    ) -> Result<(), AccountError> {
        let ConfirmedIdentity {
            signed_in_user,
            transaction: mut change_transaction,
        } = self
            .confirm_identity
            .execute(
                current_session,
                password_change.identity_proof,
                request_context,
            )
            .await?;
        self.check_new_password
            .execute(
                &password_change.new_password,
                PasswordContext {
                    person_name: &signed_in_user.name,
                    email: &signed_in_user.email,
                },
            )
            .await?;
        let new_password_hash = hash_password(password_change.new_password).await?;
        self.update_password_hash
            .execute(
                &mut *change_transaction,
                signed_in_user.id,
                &new_password_hash,
            )
            .await?;
        let ended_session_ids = self
            .revoke_other_sessions
            .execute(
                &mut *change_transaction,
                current_session,
                RevokedReason::PasswordChanged,
            )
            .await?;
        let queued_message_ids = self
            .queue_app_messages
            .execute(
                &mut change_transaction,
                AppMessageAudience::EveryGrantedApp,
                signed_in_user.id,
                AppMessageKind::Logout,
                None,
            )
            .await?;
        self.record_security_event
            .execute(
                &mut *change_transaction,
                &NewSecurityEvent {
                    event_type: SecurityEventType::PasswordChanged,
                    subject_ref: Some(signed_in_user.security_ref),
                    client_ip: request_context.client_ip,
                    user_agent: request_context.user_agent.clone(),
                    details: SecurityEventDetails::default().with_number(
                        "ended_session_count",
                        i64::try_from(ended_session_ids.len()).unwrap_or(i64::MAX),
                    )?,
                },
            )
            .await?;
        change_transaction.commit().await?;
        self.deliver_app_messages
            .deliver_now_or_leave_queued(&queued_message_ids)
            .await;
        Ok(())
    }
}
