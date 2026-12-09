use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

use crate::features::app_messages::entities::app_message::{
    AppMessageKind, ListedAppMessage, PendingAppMessage,
};

#[derive(Default)]
pub struct PostgresAppMessageSource;

impl PostgresAppMessageSource {
    pub async fn insert_for_granted_clients(
        &self,
        connection: &mut PgConnection,
        user_id: Uuid,
        excluded_client_id: Option<&str>,
        message_kind: AppMessageKind,
        session_id: Option<Uuid>,
    ) -> Result<Vec<Uuid>, sqlx::Error> {
        let granted_client_ids = sqlx::query_scalar!(
            "SELECT client_grants.client_id
             FROM accounts.client_grants
             JOIN accounts.clients ON clients.id = client_grants.client_id
             WHERE client_grants.user_id = $1
               AND clients.retired_at IS NULL
               AND client_grants.client_id IS DISTINCT FROM $2
             ORDER BY client_grants.client_id",
            user_id,
            excluded_client_id,
        )
        .fetch_all(&mut *connection)
        .await?;
        self.insert_for_clients(
            connection,
            &granted_client_ids,
            user_id,
            message_kind,
            session_id,
        )
        .await
    }

    pub async fn insert_for_granted_clients_per_session(
        &self,
        connection: &mut PgConnection,
        user_id: Uuid,
        session_ids: &[Uuid],
    ) -> Result<Vec<Uuid>, sqlx::Error> {
        if session_ids.is_empty() {
            return Ok(Vec::new());
        }
        let granted_client_ids = sqlx::query_scalar!(
            "SELECT client_grants.client_id
             FROM accounts.client_grants
             JOIN accounts.clients ON clients.id = client_grants.client_id
             WHERE client_grants.user_id = $1 AND clients.retired_at IS NULL
             ORDER BY client_grants.client_id",
            user_id,
        )
        .fetch_all(&mut *connection)
        .await?;
        let (client_ids, sids): (Vec<String>, Vec<Uuid>) = granted_client_ids
            .iter()
            .flat_map(|client_id| {
                session_ids
                    .iter()
                    .map(move |session_id| (client_id.clone(), *session_id))
            })
            .unzip();
        let message_ids: Vec<Uuid> = client_ids.iter().map(|_| Uuid::now_v7()).collect();
        sqlx::query!(
            r#"INSERT INTO accounts.app_messages (id, client_id, kind, subject, sid, next_attempt_at)
               SELECT message_id, client_id, 'logout', $4, sid, now() + interval '1 minute'
               FROM unnest($1::uuid[], $2::text[], $3::uuid[]) AS queued (message_id, client_id, sid)"#,
            &message_ids,
            &client_ids,
            &sids,
            user_id,
        )
        .execute(&mut *connection)
        .await?;
        Ok(message_ids)
    }

    pub async fn insert_for_clients(
        &self,
        connection: &mut PgConnection,
        client_ids: &[String],
        user_id: Uuid,
        message_kind: AppMessageKind,
        session_id: Option<Uuid>,
    ) -> Result<Vec<Uuid>, sqlx::Error> {
        let message_ids: Vec<Uuid> = client_ids.iter().map(|_| Uuid::now_v7()).collect();
        sqlx::query!(
            r#"INSERT INTO accounts.app_messages (id, client_id, kind, subject, sid, next_attempt_at)
               SELECT message_id, client_id, $3, $4, $5, now() + interval '1 minute'
               FROM unnest($1::uuid[], $2::text[]) AS queued (message_id, client_id)"#,
            &message_ids,
            client_ids,
            message_kind as AppMessageKind,
            user_id,
            session_id,
        )
        .execute(&mut *connection)
        .await?;
        Ok(message_ids)
    }

    pub async fn find_undelivered(
        &self,
        executor: impl PgExecutor<'_>,
        message_ids: &[Uuid],
    ) -> Result<Vec<PendingAppMessage>, sqlx::Error> {
        sqlx::query_as!(
            PendingAppMessage,
            r#"SELECT app_messages.id, app_messages.client_id,
                      app_messages.kind AS "kind: AppMessageKind",
                      app_messages.subject, app_messages.sid, app_messages.attempts,
                      clients.backchannel_uri
               FROM accounts.app_messages
               JOIN accounts.clients ON clients.id = app_messages.client_id
               WHERE app_messages.id = ANY($1)
                 AND app_messages.delivered_at IS NULL
                 AND app_messages.failed_at IS NULL
               ORDER BY app_messages.id"#,
            message_ids,
        )
        .fetch_all(executor)
        .await
    }

    pub async fn claim_due(
        &self,
        executor: impl PgExecutor<'_>,
        batch_size: i64,
        claim_minutes: i32,
    ) -> Result<Vec<PendingAppMessage>, sqlx::Error> {
        sqlx::query_as!(
            PendingAppMessage,
            r#"WITH due AS (
                   SELECT id FROM accounts.app_messages
                   WHERE delivered_at IS NULL AND failed_at IS NULL AND next_attempt_at <= now()
                   ORDER BY next_attempt_at
                   LIMIT $1
                   FOR UPDATE SKIP LOCKED
               ), claimed AS (
                   UPDATE accounts.app_messages
                   SET next_attempt_at = now() + make_interval(mins => $2)
                   FROM due
                   WHERE app_messages.id = due.id
                   RETURNING app_messages.id, app_messages.client_id, app_messages.kind,
                             app_messages.subject, app_messages.sid, app_messages.attempts
               )
               SELECT claimed.id AS "id!", claimed.client_id AS "client_id!",
                      claimed.kind AS "kind!: AppMessageKind",
                      claimed.subject AS "subject!", claimed.sid,
                      claimed.attempts AS "attempts!", clients.backchannel_uri
               FROM claimed
               JOIN accounts.clients ON clients.id = claimed.client_id
               ORDER BY claimed.id"#,
            batch_size,
            claim_minutes,
        )
        .fetch_all(executor)
        .await
    }

    pub async fn record_delivered(
        &self,
        executor: impl PgExecutor<'_>,
        message_id: Uuid,
        response_status: i16,
    ) -> Result<(), sqlx::Error> {
        sqlx::query!(
            "UPDATE accounts.app_messages
             SET delivered_at = now(), attempts = attempts + 1, last_response_status = $2
             WHERE id = $1",
            message_id,
            response_status,
        )
        .execute(executor)
        .await?;
        Ok(())
    }

    pub async fn record_rejected(
        &self,
        executor: impl PgExecutor<'_>,
        message_id: Uuid,
        response_status: i16,
    ) -> Result<(), sqlx::Error> {
        sqlx::query!(
            "UPDATE accounts.app_messages
             SET failed_at = now(), attempts = attempts + 1, last_response_status = $2
             WHERE id = $1",
            message_id,
            response_status,
        )
        .execute(executor)
        .await?;
        Ok(())
    }

    pub async fn record_retry(
        &self,
        executor: impl PgExecutor<'_>,
        message_id: Uuid,
        response_status: Option<i16>,
        delay_minutes: i32,
        give_up_after_days: i32,
    ) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar!(
            r#"UPDATE accounts.app_messages
               SET attempts = attempts + 1,
                   last_response_status = $2,
                   next_attempt_at = now() + make_interval(mins => $3),
                   failed_at = CASE
                       WHEN now() + make_interval(mins => $3) > created_at + make_interval(days => $4)
                       THEN now()
                   END
               WHERE id = $1
               RETURNING failed_at IS NOT NULL AS "gave_up!""#,
            message_id,
            response_status,
            delay_minutes,
            give_up_after_days,
        )
        .fetch_one(executor)
        .await
    }

    pub async fn list(
        &self,
        executor: impl PgExecutor<'_>,
        is_failed: bool,
    ) -> Result<Vec<ListedAppMessage>, sqlx::Error> {
        sqlx::query_as!(
            ListedAppMessage,
            r#"SELECT id, client_id, kind AS "kind: AppMessageKind", attempts, last_response_status,
                      to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS "created_at_utc!",
                      to_char(next_attempt_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS "next_attempt_at_utc!"
               FROM accounts.app_messages
               WHERE delivered_at IS NULL
                 AND (failed_at IS NOT NULL) = $1
               ORDER BY created_at"#,
            is_failed,
        )
        .fetch_all(executor)
        .await
    }
}
