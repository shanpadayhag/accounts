use sqlx::PgPool;

use crate::core::config::app_config::Deployment;
use crate::features::clients::data_sources::postgres::client_source::PostgresClientSource;
use crate::features::clients::error::ClientError;

pub struct RefusePatternsInProd<'a> {
    db_pool: &'a PgPool,
    postgres_client_source: PostgresClientSource,
}

impl<'a> RefusePatternsInProd<'a> {
    pub fn new(db_pool: &'a PgPool) -> Self {
        Self {
            db_pool,
            postgres_client_source: PostgresClientSource,
        }
    }

    pub async fn execute(&self, deployment: Deployment) -> Result<(), ClientError> {
        if deployment != Deployment::Prod {
            return Ok(());
        }
        let client_ids = self
            .postgres_client_source
            .find_ids_with_patterns(self.db_pool)
            .await?;
        if client_ids.is_empty() {
            Ok(())
        } else {
            Err(ClientError::PatternsInProd(client_ids.join(", ")))
        }
    }
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;

    use super::*;
    use crate::features::clients::actions::check_client_settings::tests::daibx_settings;
    use crate::features::clients::actions::register_client::RegisterClient;
    use crate::features::clients::entities::client::ClientSettings;

    async fn register_daibx_with_a_preview_pattern(db_pool: &PgPool) {
        RegisterClient::new(db_pool)
            .execute(
                "daibx",
                ClientSettings {
                    redirect_uri_patterns: vec![String::from(
                        "https://dai-bx-web-*-shans-projects-a71057cb.vercel.app/backend/auth/callback",
                    )],
                    ..daibx_settings()
                },
            )
            .await
            .expect("registration should succeed");
    }

    #[sqlx::test]
    async fn refuses_to_start_prod_while_a_client_has_patterns(db_pool: PgPool) {
        register_daibx_with_a_preview_pattern(&db_pool).await;

        let check_result = RefusePatternsInProd::new(&db_pool)
            .execute(Deployment::Prod)
            .await;

        assert!(
            matches!(check_result, Err(ClientError::PatternsInProd(client_ids)) if client_ids == "daibx")
        );
    }

    #[sqlx::test]
    async fn lets_dev_start_with_patterns(db_pool: PgPool) {
        register_daibx_with_a_preview_pattern(&db_pool).await;

        assert!(
            RefusePatternsInProd::new(&db_pool)
                .execute(Deployment::Dev)
                .await
                .is_ok()
        );
    }

    #[sqlx::test]
    async fn lets_prod_start_with_exact_uris_only(db_pool: PgPool) {
        RegisterClient::new(&db_pool)
            .execute("daibx", daibx_settings())
            .await
            .expect("registration should succeed");

        assert!(
            RefusePatternsInProd::new(&db_pool)
                .execute(Deployment::Prod)
                .await
                .is_ok()
        );
    }
}
