use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::core::request_context::RequestContext;
use crate::core::security::id_token_keyring::IdTokenKeyring;
use crate::core::state::AppState;
use crate::core::utc_instant::UtcInstant;
use crate::features::app_messages::actions::deliver_app_messages::DeliverAppMessages;
use crate::features::app_messages::actions::queue_app_messages::{
    AppMessageAudience, QueueAppMessages,
};
use crate::features::app_messages::entities::app_message::AppMessageKind;
use crate::features::authorization_codes::actions::claim_authorization_code::{
    ClaimAuthorizationCode, ClaimedCode,
};
use crate::features::authorization_codes::entities::authorization_code::{
    StoredAuthorizationCode, verifier_matches_challenge,
};
use crate::features::client_grants::actions::record_client_grant::RecordClientGrant;
use crate::features::oauth::entities::id_token_claims::{IdTokenSubject, id_token_claims};
use crate::features::oauth::entities::token_request::CodeGrant;
use crate::features::oauth::error::OAuthError;
use crate::features::security_log::actions::record_security_event::RecordSecurityEvent;
use crate::features::security_log::entities::security_event::{
    NewSecurityEvent, SecurityEventDetails, SecurityEventType,
};
use crate::features::sessions::actions::revoke_session::RevokeSession;
use crate::features::sessions::entities::session::RevokedReason;
use crate::features::users::actions::find_user_by_id::FindUserById;

const MILLIS_PER_SECOND: i64 = 1000;

#[derive(Debug, PartialEq, Eq)]
pub enum TokenExchange {
    Issued { id_token: String },
    InvalidGrant,
}

pub struct ExchangeCodeForIdToken<'a> {
    db_pool: &'a PgPool,
    issuer: &'a str,
    id_token_keyring: &'a IdTokenKeyring,
    claim_authorization_code: ClaimAuthorizationCode,
    record_client_grant: RecordClientGrant,
    find_user_by_id: FindUserById,
    revoke_session: RevokeSession,
    queue_app_messages: QueueAppMessages,
    deliver_app_messages: DeliverAppMessages<'a>,
    record_security_event: RecordSecurityEvent,
}

impl<'a> ExchangeCodeForIdToken<'a> {
    pub fn new(app_state: &'a AppState) -> Self {
        Self {
            db_pool: &app_state.db_pool,
            issuer: app_state.app_config.issuer(),
            id_token_keyring: &app_state.app_config.id_token_keyring,
            claim_authorization_code: ClaimAuthorizationCode::new(),
            record_client_grant: RecordClientGrant::new(),
            find_user_by_id: FindUserById::new(),
            revoke_session: RevokeSession::new(),
            queue_app_messages: QueueAppMessages::new(),
            deliver_app_messages: DeliverAppMessages::new(app_state),
            record_security_event: RecordSecurityEvent::new(),
        }
    }

    pub async fn execute(
        &self,
        client_id: &str,
        code_grant: &CodeGrant,
        request_context: &RequestContext,
    ) -> Result<TokenExchange, OAuthError> {
        let mut exchange_transaction = self.db_pool.begin().await?;
        let claimed_code = self
            .claim_authorization_code
            .execute(&mut exchange_transaction, &code_grant.code, |stored_code| {
                stored_code.client_id == client_id
                    && stored_code.redirect_uri == code_grant.redirect_uri
                    && verifier_matches_challenge(
                        &code_grant.code_verifier,
                        &stored_code.code_challenge,
                    )
            })
            .await?;
        let stored_code = match claimed_code {
            ClaimedCode::Claimed(stored_code) => stored_code,
            ClaimedCode::AlreadyUsed(stored_code) => {
                let queued_message_ids = self
                    .end_session_behind_reused_code(
                        &mut exchange_transaction,
                        &stored_code,
                        request_context,
                    )
                    .await?;
                exchange_transaction.commit().await?;
                self.deliver_app_messages
                    .deliver_now_or_leave_queued(&queued_message_ids)
                    .await;
                return Ok(TokenExchange::InvalidGrant);
            }
            ClaimedCode::Unknown | ClaimedCode::Expired | ClaimedCode::Refused => {
                return Ok(TokenExchange::InvalidGrant);
            }
        };
        let Some(user) = self
            .find_user_by_id
            .execute(&mut *exchange_transaction, stored_code.user_id)
            .await?
        else {
            return Ok(TokenExchange::InvalidGrant);
        };
        self.record_client_grant
            .execute(&mut *exchange_transaction, user.id, client_id)
            .await?;
        let id_token = self.id_token_keyring.sign(
            "JWT",
            &id_token_claims(
                &IdTokenSubject {
                    issuer: self.issuer,
                    user_id: user.id,
                    client_id,
                    auth_time_unix_seconds: stored_code.auth_time_unix_seconds,
                    nonce: &stored_code.nonce,
                    session_id: stored_code.accounts_session_id,
                    name: &user.name,
                    email: &user.email,
                    is_email_verified: user.is_email_verified,
                },
                UtcInstant::now().unix_millis() / MILLIS_PER_SECOND,
            ),
        );
        self.record_code_event(
            &mut exchange_transaction,
            SecurityEventType::IdTokenIssued,
            user.security_ref,
            client_id,
            request_context,
        )
        .await?;
        exchange_transaction.commit().await?;
        Ok(TokenExchange::Issued { id_token })
    }

    async fn end_session_behind_reused_code(
        &self,
        connection: &mut PgConnection,
        stored_code: &StoredAuthorizationCode,
        request_context: &RequestContext,
    ) -> Result<Vec<Uuid>, OAuthError> {
        self.revoke_session
            .execute(
                &mut *connection,
                stored_code.accounts_session_id,
                RevokedReason::CodeReuse,
            )
            .await?;
        let queued_message_ids = self
            .queue_app_messages
            .execute(
                connection,
                AppMessageAudience::EveryGrantedApp,
                stored_code.user_id,
                AppMessageKind::Logout,
                Some(stored_code.accounts_session_id),
            )
            .await?;
        if let Some(user) = self
            .find_user_by_id
            .execute(&mut *connection, stored_code.user_id)
            .await?
        {
            self.record_code_event(
                connection,
                SecurityEventType::CodeReuseDetected,
                user.security_ref,
                &stored_code.client_id,
                request_context,
            )
            .await?;
        }
        Ok(queued_message_ids)
    }

    async fn record_code_event(
        &self,
        connection: &mut PgConnection,
        event_type: SecurityEventType,
        security_ref: Uuid,
        client_id: &str,
        request_context: &RequestContext,
    ) -> Result<(), OAuthError> {
        self.record_security_event
            .execute(
                connection,
                &NewSecurityEvent {
                    event_type,
                    subject_ref: Some(security_ref),
                    client_ip: request_context.client_ip,
                    user_agent: request_context.user_agent.clone(),
                    details: SecurityEventDetails::default().with_text("client_id", client_id)?,
                },
            )
            .await?;
        Ok(())
    }
}
