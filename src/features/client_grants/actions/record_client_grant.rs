use sqlx::PgExecutor;
use uuid::Uuid;

use crate::features::client_grants::data_sources::postgres::client_grant_source::PostgresClientGrantSource;
use crate::features::client_grants::error::ClientGrantError;

#[derive(Default)]
pub struct RecordClientGrant {
    postgres_client_grant_source: PostgresClientGrantSource,
}

impl RecordClientGrant {
    pub fn new() -> Self {
        Self {
            postgres_client_grant_source: PostgresClientGrantSource,
        }
    }

    pub async fn execute(
        &self,
        executor: impl PgExecutor<'_>,
        user_id: Uuid,
        client_id: &str,
    ) -> Result<(), ClientGrantError> {
        Ok(self
            .postgres_client_grant_source
            .upsert(executor, user_id, client_id)
            .await?)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use sqlx::PgPool;

    use super::*;
    use crate::features::client_grants::actions::list_client_grants::ListClientGrants;
    use crate::features::clients::actions::check_client_settings::tests::daibx_settings;
    use crate::features::clients::actions::register_client::RegisterClient;
    use crate::features::users::actions::create_user::CreateUser;
    use crate::features::users::entities::user::NewUser;

    pub(crate) async fn seed_user(db_pool: &PgPool, email: &str) -> Uuid {
        CreateUser::new()
            .execute(
                db_pool,
                &NewUser {
                    name: String::from("Shan Padayhag"),
                    email: email.to_owned(),
                    password_hash: String::from("unused"),
                    terms_version: String::from("test-terms-1"),
                    signed_up_via_client_id: None,
                },
            )
            .await
            .expect("creating should run")
            .expect("the email should be free")
            .id
    }

    pub(crate) async fn seed_client(db_pool: &PgPool, client_id: &str, display_name: &str) {
        RegisterClient::new(db_pool)
            .execute(
                client_id,
                crate::features::clients::entities::client::ClientSettings {
                    display_name: display_name.to_owned(),
                    ..daibx_settings()
                },
            )
            .await
            .expect("registering should succeed");
    }

    #[sqlx::test]
    async fn records_each_app_once_and_moves_last_used(db_pool: PgPool) {
        let user_id = seed_user(&db_pool, "person@example.com").await;
        seed_client(&db_pool, "daibx", "DaiBX").await;
        RecordClientGrant::new()
            .execute(&db_pool, user_id, "daibx")
            .await
            .expect("recording should succeed");
        sqlx::query("UPDATE accounts.client_grants SET first_used_at = now() - interval '2 days', last_used_at = now() - interval '1 day'")
            .execute(&db_pool)
            .await
            .expect("ageing should succeed");

        RecordClientGrant::new()
            .execute(&db_pool, user_id, "daibx")
            .await
            .expect("recording again should succeed");

        let client_grants = ListClientGrants::new()
            .execute(&db_pool, user_id)
            .await
            .expect("listing should succeed");
        assert_eq!(client_grants.len(), 1);
        assert_eq!(client_grants[0].display_name, "DaiBX");
        assert!(client_grants[0].first_used_at < client_grants[0].last_used_at);
    }
}
