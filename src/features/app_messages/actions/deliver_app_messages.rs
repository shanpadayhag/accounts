use std::time::Duration;

use futures_util::future::join_all;
use reqwest::header::CONTENT_TYPE;
use sqlx::PgPool;
use uuid::Uuid;

use crate::core::security::id_token_keyring::IdTokenKeyring;
use crate::core::state::AppState;
use crate::core::utc_instant::UtcInstant;
use crate::features::app_messages::data_sources::postgres::app_message_source::PostgresAppMessageSource;
use crate::features::app_messages::entities::app_message::{
    AppMessageKind, DeliveryOutcome, GIVE_UP_AFTER_DAYS, LOGOUT_TOKEN_TYPE, PendingAppMessage,
    delivery_outcome, logout_token_claims, retry_delay_minutes,
};
use crate::features::app_messages::error::AppMessageError;
use crate::features::security_log::actions::record_security_event::RecordSecurityEvent;
use crate::features::security_log::entities::security_event::{
    NewSecurityEvent, SecurityEventDetails, SecurityEventType,
};
use crate::features::users::actions::find_user_by_id::FindUserById;

pub const INLINE_DELIVERY_TIMEOUT: Duration = Duration::from_secs(2);
const SCHEDULED_CLAIM_MINUTES: i32 = 5;
const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
const MILLIS_PER_SECOND: i64 = 1000;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryTally {
    pub delivered_count: usize,
    pub retrying_count: usize,
    pub failed_count: usize,
}

enum DeliveryResult {
    Delivered,
    Retrying,
    Failed,
}

pub struct DeliverAppMessages<'a> {
    db_pool: &'a PgPool,
    http_client: &'a reqwest::Client,
    issuer: &'a str,
    id_token_keyring: &'a IdTokenKeyring,
    postgres_app_message_source: PostgresAppMessageSource,
    find_user_by_id: FindUserById,
    record_security_event: RecordSecurityEvent,
}

impl<'a> DeliverAppMessages<'a> {
    pub fn new(app_state: &'a AppState) -> Self {
        Self {
            db_pool: &app_state.db_pool,
            http_client: &app_state.http_client,
            issuer: app_state.app_config.issuer(),
            id_token_keyring: &app_state.app_config.id_token_keyring,
            postgres_app_message_source: PostgresAppMessageSource,
            find_user_by_id: FindUserById::new(),
            record_security_event: RecordSecurityEvent::new(),
        }
    }

    pub async fn deliver_now(
        &self,
        message_ids: &[Uuid],
    ) -> Result<DeliveryTally, AppMessageError> {
        if message_ids.is_empty() {
            return Ok(DeliveryTally::default());
        }
        let pending_messages = self
            .postgres_app_message_source
            .find_undelivered(self.db_pool, message_ids)
            .await?;
        self.deliver(&pending_messages).await
    }

    pub async fn deliver_now_or_leave_queued(&self, message_ids: &[Uuid]) {
        if let Err(delivery_error) = self.deliver_now(message_ids).await {
            tracing::error!(error = %delivery_error, "app messages left for the scheduler");
        }
    }

    pub async fn deliver_due(&self, batch_size: i64) -> Result<DeliveryTally, AppMessageError> {
        let due_messages = self
            .postgres_app_message_source
            .claim_due(self.db_pool, batch_size, SCHEDULED_CLAIM_MINUTES)
            .await?;
        self.deliver(&due_messages).await
    }

    async fn deliver(
        &self,
        pending_messages: &[PendingAppMessage],
    ) -> Result<DeliveryTally, AppMessageError> {
        let delivery_results = join_all(
            pending_messages
                .iter()
                .map(|pending_message| self.deliver_one(pending_message)),
        )
        .await;
        let mut delivery_tally = DeliveryTally::default();
        for delivery_result in delivery_results {
            match delivery_result? {
                DeliveryResult::Delivered => delivery_tally.delivered_count += 1,
                DeliveryResult::Retrying => delivery_tally.retrying_count += 1,
                DeliveryResult::Failed => delivery_tally.failed_count += 1,
            }
        }
        Ok(delivery_tally)
    }

    async fn deliver_one(
        &self,
        pending_message: &PendingAppMessage,
    ) -> Result<DeliveryResult, AppMessageError> {
        let logout_token = self.id_token_keyring.sign(
            LOGOUT_TOKEN_TYPE,
            &logout_token_claims(
                self.issuer,
                pending_message,
                UtcInstant::now().unix_millis() / MILLIS_PER_SECOND,
            ),
        );
        let form_body = serde_urlencoded::to_string([("logout_token", logout_token.as_str())])
            .unwrap_or_default();
        let response_status = self
            .http_client
            .post(&pending_message.backchannel_uri)
            .header(CONTENT_TYPE, FORM_CONTENT_TYPE)
            .timeout(INLINE_DELIVERY_TIMEOUT)
            .body(form_body)
            .send()
            .await
            .ok()
            .map(|response| response.status().as_u16());
        let stored_status = response_status.and_then(|status| i16::try_from(status).ok());
        match delivery_outcome(response_status) {
            DeliveryOutcome::Delivered => {
                self.postgres_app_message_source
                    .record_delivered(
                        self.db_pool,
                        pending_message.id,
                        stored_status.unwrap_or_default(),
                    )
                    .await?;
                let event_type = match pending_message.kind {
                    AppMessageKind::Logout => SecurityEventType::AppToldToSignOut,
                    AppMessageKind::Erase => SecurityEventType::AppToldToErase,
                };
                self.record_message_event(pending_message, event_type, stored_status)
                    .await?;
                Ok(DeliveryResult::Delivered)
            }
            DeliveryOutcome::Rejected => {
                self.postgres_app_message_source
                    .record_rejected(
                        self.db_pool,
                        pending_message.id,
                        stored_status.unwrap_or_default(),
                    )
                    .await?;
                self.record_message_event(
                    pending_message,
                    SecurityEventType::AppMessageFailed,
                    stored_status,
                )
                .await?;
                Ok(DeliveryResult::Failed)
            }
            DeliveryOutcome::TryAgain => {
                let has_given_up = self
                    .postgres_app_message_source
                    .record_retry(
                        self.db_pool,
                        pending_message.id,
                        stored_status,
                        retry_delay_minutes(pending_message.attempts + 1),
                        GIVE_UP_AFTER_DAYS,
                    )
                    .await?;
                if !has_given_up {
                    return Ok(DeliveryResult::Retrying);
                }
                self.record_message_event(
                    pending_message,
                    SecurityEventType::AppMessageFailed,
                    stored_status,
                )
                .await?;
                Ok(DeliveryResult::Failed)
            }
        }
    }

    async fn record_message_event(
        &self,
        pending_message: &PendingAppMessage,
        event_type: SecurityEventType,
        response_status: Option<i16>,
    ) -> Result<(), AppMessageError> {
        let subject_ref = self
            .find_user_by_id
            .execute(self.db_pool, pending_message.subject)
            .await?
            .map(|found_user| found_user.security_ref);
        let mut details = SecurityEventDetails::default()
            .with_text("client_id", &pending_message.client_id)?
            .with_text("message_id", &pending_message.id.to_string())?;
        if let Some(response_status) = response_status {
            details = details.with_number("response_status", i64::from(response_status))?;
        }
        self.record_security_event
            .execute(
                self.db_pool,
                &NewSecurityEvent {
                    event_type,
                    subject_ref,
                    client_ip: None,
                    user_agent: None,
                    details,
                },
            )
            .await?;
        Ok(())
    }
}
