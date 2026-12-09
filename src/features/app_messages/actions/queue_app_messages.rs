use sqlx::PgConnection;
use uuid::Uuid;

use crate::features::app_messages::data_sources::postgres::app_message_source::PostgresAppMessageSource;
use crate::features::app_messages::entities::app_message::AppMessageKind;
use crate::features::app_messages::error::AppMessageError;

pub enum AppMessageAudience<'a> {
    EveryGrantedApp,
    EveryGrantedAppExcept(&'a str),
    OneApp(&'a str),
}

#[derive(Default)]
pub struct QueueAppMessages {
    postgres_app_message_source: PostgresAppMessageSource,
}

impl QueueAppMessages {
    pub fn new() -> Self {
        Self {
            postgres_app_message_source: PostgresAppMessageSource,
        }
    }

    pub async fn execute(
        &self,
        connection: &mut PgConnection,
        audience: AppMessageAudience<'_>,
        user_id: Uuid,
        message_kind: AppMessageKind,
        session_id: Option<Uuid>,
    ) -> Result<Vec<Uuid>, AppMessageError> {
        let session_id = session_id.filter(|_| message_kind == AppMessageKind::Logout);
        Ok(match audience {
            AppMessageAudience::EveryGrantedApp => {
                self.postgres_app_message_source
                    .insert_for_granted_clients(connection, user_id, None, message_kind, session_id)
                    .await?
            }
            AppMessageAudience::EveryGrantedAppExcept(excluded_client_id) => {
                self.postgres_app_message_source
                    .insert_for_granted_clients(
                        connection,
                        user_id,
                        Some(excluded_client_id),
                        message_kind,
                        session_id,
                    )
                    .await?
            }
            AppMessageAudience::OneApp(client_id) => {
                self.postgres_app_message_source
                    .insert_for_clients(
                        connection,
                        &[client_id.to_owned()],
                        user_id,
                        message_kind,
                        session_id,
                    )
                    .await?
            }
        })
    }
}

impl QueueAppMessages {
    pub async fn execute_for_ended_sessions(
        &self,
        connection: &mut PgConnection,
        user_id: Uuid,
        ended_session_ids: &[Uuid],
    ) -> Result<Vec<Uuid>, AppMessageError> {
        Ok(self
            .postgres_app_message_source
            .insert_for_granted_clients_per_session(connection, user_id, ended_session_ids)
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;

    use super::*;
    use crate::features::client_grants::actions::record_client_grant::RecordClientGrant;
    use crate::features::client_grants::actions::record_client_grant::tests::{
        seed_client, seed_user,
    };

    type QueuedRow = (String, AppMessageKind, Uuid, Option<Uuid>);

    async fn queued_rows(db_pool: &PgPool) -> Vec<QueuedRow> {
        sqlx::query_as(
            "SELECT client_id, kind, subject, sid FROM accounts.app_messages ORDER BY client_id",
        )
        .fetch_all(db_pool)
        .await
        .expect("listing should succeed")
    }

    async fn seed_person_using_two_apps(db_pool: &PgPool) -> Uuid {
        let user_id = seed_user(db_pool, "person@example.com").await;
        let other_user_id = seed_user(db_pool, "other@example.com").await;
        seed_client(db_pool, "daibx", "DaiBX").await;
        seed_client(db_pool, "study-aid", "Study Aid").await;
        seed_client(db_pool, "savings-tracker", "Savings Tracker").await;
        for (granted_user_id, client_id) in [
            (user_id, "daibx"),
            (user_id, "study-aid"),
            (user_id, "savings-tracker"),
            (other_user_id, "daibx"),
        ] {
            RecordClientGrant::new()
                .execute(db_pool, granted_user_id, client_id)
                .await
                .expect("recording should succeed");
        }
        sqlx::query("UPDATE accounts.clients SET retired_at = now() WHERE id = 'savings-tracker'")
            .execute(db_pool)
            .await
            .expect("retiring should succeed");
        user_id
    }

    #[sqlx::test]
    async fn queues_a_logout_for_every_ended_session_at_every_live_app(db_pool: PgPool) {
        let user_id = seed_person_using_two_apps(&db_pool).await;
        let ended_session_ids = [Uuid::now_v7(), Uuid::now_v7()];
        let mut connection = db_pool.acquire().await.expect("a connection");

        let message_ids = QueueAppMessages::new()
            .execute_for_ended_sessions(&mut connection, user_id, &ended_session_ids)
            .await
            .expect("queueing should succeed");

        assert_eq!(message_ids.len(), 4);
        let queued_pairs: Vec<(String, Option<Uuid>)> = queued_rows(&db_pool)
            .await
            .into_iter()
            .map(|(client_id, _, _, sid)| (client_id, sid))
            .collect();
        for client_id in ["daibx", "study-aid"] {
            for ended_session_id in ended_session_ids {
                assert!(queued_pairs.contains(&(String::from(client_id), Some(ended_session_id))));
            }
        }
    }

    #[sqlx::test]
    async fn can_leave_out_the_app_that_asked(db_pool: PgPool) {
        let user_id = seed_person_using_two_apps(&db_pool).await;
        let mut connection = db_pool.acquire().await.expect("a connection");

        QueueAppMessages::new()
            .execute(
                &mut connection,
                AppMessageAudience::EveryGrantedAppExcept("daibx"),
                user_id,
                AppMessageKind::Logout,
                None,
            )
            .await
            .expect("queueing should succeed");

        let queued_client_ids: Vec<String> = queued_rows(&db_pool)
            .await
            .into_iter()
            .map(|(client_id, ..)| client_id)
            .collect();
        assert_eq!(queued_client_ids, ["study-aid"]);
    }

    #[sqlx::test]
    async fn queues_one_message_for_each_live_app_the_person_used(db_pool: PgPool) {
        let user_id = seed_person_using_two_apps(&db_pool).await;
        let session_id = Uuid::now_v7();
        let mut connection = db_pool.acquire().await.expect("a connection");

        let message_ids = QueueAppMessages::new()
            .execute(
                &mut connection,
                AppMessageAudience::EveryGrantedApp,
                user_id,
                AppMessageKind::Logout,
                Some(session_id),
            )
            .await
            .expect("queueing should succeed");

        assert_eq!(message_ids.len(), 2);
        assert_eq!(
            queued_rows(&db_pool).await,
            vec![
                (
                    String::from("daibx"),
                    AppMessageKind::Logout,
                    user_id,
                    Some(session_id)
                ),
                (
                    String::from("study-aid"),
                    AppMessageKind::Logout,
                    user_id,
                    Some(session_id)
                ),
            ]
        );
    }

    #[sqlx::test]
    async fn an_erase_message_never_names_a_session(db_pool: PgPool) {
        let user_id = seed_person_using_two_apps(&db_pool).await;
        let mut connection = db_pool.acquire().await.expect("a connection");

        QueueAppMessages::new()
            .execute(
                &mut connection,
                AppMessageAudience::EveryGrantedApp,
                user_id,
                AppMessageKind::Erase,
                Some(Uuid::now_v7()),
            )
            .await
            .expect("queueing should succeed");

        assert!(
            queued_rows(&db_pool)
                .await
                .iter()
                .all(|queued_row| queued_row.3.is_none())
        );
    }

    #[sqlx::test]
    async fn queues_for_one_named_app(db_pool: PgPool) {
        let user_id = seed_person_using_two_apps(&db_pool).await;
        let mut connection = db_pool.acquire().await.expect("a connection");

        QueueAppMessages::new()
            .execute(
                &mut connection,
                AppMessageAudience::OneApp("study-aid"),
                user_id,
                AppMessageKind::Logout,
                None,
            )
            .await
            .expect("queueing should succeed");

        assert_eq!(
            queued_rows(&db_pool).await,
            vec![(
                String::from("study-aid"),
                AppMessageKind::Logout,
                user_id,
                None
            )]
        );
    }

    #[sqlx::test]
    async fn queues_nothing_for_a_person_who_used_no_app(db_pool: PgPool) {
        let user_id = seed_user(&db_pool, "person@example.com").await;
        let mut connection = db_pool.acquire().await.expect("a connection");

        let message_ids = QueueAppMessages::new()
            .execute(
                &mut connection,
                AppMessageAudience::EveryGrantedApp,
                user_id,
                AppMessageKind::Logout,
                None,
            )
            .await
            .expect("queueing should succeed");

        assert!(message_ids.is_empty());
        assert!(queued_rows(&db_pool).await.is_empty());
    }
}
