use sqlx::PgExecutor;

use crate::features::clients::entities::brand_colors::BrandColors;
use crate::features::clients::entities::client::{Client, ClientSettings};

#[derive(Default)]
pub struct PostgresClientSource;

struct ClientRow {
    id: String,
    display_name: String,
    brand_light: String,
    brand_ink_light: String,
    brand_text_light: String,
    brand_dark: String,
    brand_ink_dark: String,
    brand_text_dark: String,
    logo: String,
    secret_hash: Vec<u8>,
    live_previous_secret_hash: Option<Vec<u8>>,
    redirect_uris: Vec<String>,
    redirect_uri_patterns: Vec<String>,
    post_sign_out_uris: Vec<String>,
    backchannel_uri: String,
    is_retired: bool,
}

impl From<ClientRow> for Client {
    fn from(client_row: ClientRow) -> Self {
        Client {
            id: client_row.id,
            display_name: client_row.display_name,
            brand_colors: BrandColors {
                brand_light: client_row.brand_light,
                brand_ink_light: client_row.brand_ink_light,
                brand_text_light: client_row.brand_text_light,
                brand_dark: client_row.brand_dark,
                brand_ink_dark: client_row.brand_ink_dark,
                brand_text_dark: client_row.brand_text_dark,
            },
            logo: client_row.logo,
            secret_hash: client_row.secret_hash,
            live_previous_secret_hash: client_row.live_previous_secret_hash,
            redirect_uris: client_row.redirect_uris,
            redirect_uri_patterns: client_row.redirect_uri_patterns,
            post_sign_out_uris: client_row.post_sign_out_uris,
            backchannel_uri: client_row.backchannel_uri,
            is_retired: client_row.is_retired,
        }
    }
}

impl PostgresClientSource {
    pub async fn insert(
        &self,
        executor: impl PgExecutor<'_>,
        client_id: &str,
        client_settings: &ClientSettings,
        secret_hash: &[u8],
    ) -> Result<bool, sqlx::Error> {
        let brand_colors = &client_settings.brand_colors;
        let inserted_id = sqlx::query_scalar!(
            "INSERT INTO accounts.clients (
                 id, display_name, brand_light, brand_ink_light, brand_text_light,
                 brand_dark, brand_ink_dark, brand_text_dark, logo, secret_hash,
                 redirect_uris, redirect_uri_patterns, post_sign_out_uris, backchannel_uri
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
             ON CONFLICT (id) DO NOTHING
             RETURNING id",
            client_id,
            client_settings.display_name,
            brand_colors.brand_light,
            brand_colors.brand_ink_light,
            brand_colors.brand_text_light,
            brand_colors.brand_dark,
            brand_colors.brand_ink_dark,
            brand_colors.brand_text_dark,
            client_settings.logo,
            secret_hash,
            &client_settings.redirect_uris,
            &client_settings.redirect_uri_patterns,
            &client_settings.post_sign_out_uris,
            client_settings.backchannel_uri,
        )
        .fetch_optional(executor)
        .await?;
        Ok(inserted_id.is_some())
    }

    pub async fn update(
        &self,
        executor: impl PgExecutor<'_>,
        client_id: &str,
        client_settings: &ClientSettings,
    ) -> Result<bool, sqlx::Error> {
        let brand_colors = &client_settings.brand_colors;
        let updated_result = sqlx::query!(
            "UPDATE accounts.clients
             SET display_name = $2, brand_light = $3, brand_ink_light = $4, brand_text_light = $5,
                 brand_dark = $6, brand_ink_dark = $7, brand_text_dark = $8, logo = $9,
                 redirect_uris = $10, redirect_uri_patterns = $11, post_sign_out_uris = $12,
                 backchannel_uri = $13, updated_at = now()
             WHERE id = $1 AND retired_at IS NULL",
            client_id,
            client_settings.display_name,
            brand_colors.brand_light,
            brand_colors.brand_ink_light,
            brand_colors.brand_text_light,
            brand_colors.brand_dark,
            brand_colors.brand_ink_dark,
            brand_colors.brand_text_dark,
            client_settings.logo,
            &client_settings.redirect_uris,
            &client_settings.redirect_uri_patterns,
            &client_settings.post_sign_out_uris,
            client_settings.backchannel_uri,
        )
        .execute(executor)
        .await?;
        Ok(updated_result.rows_affected() == 1)
    }

    pub async fn rotate_secret(
        &self,
        executor: impl PgExecutor<'_>,
        client_id: &str,
        new_secret_hash: &[u8],
        previous_valid_for_seconds: i64,
    ) -> Result<bool, sqlx::Error> {
        let updated_result = sqlx::query!(
            "UPDATE accounts.clients
             SET previous_secret_hash = secret_hash,
                 previous_secret_expires_at = now() + make_interval(secs => $3::float8),
                 secret_hash = $2,
                 updated_at = now()
             WHERE id = $1 AND retired_at IS NULL",
            client_id,
            new_secret_hash,
            previous_valid_for_seconds as f64,
        )
        .execute(executor)
        .await?;
        Ok(updated_result.rows_affected() == 1)
    }

    pub async fn retire(
        &self,
        executor: impl PgExecutor<'_>,
        client_id: &str,
    ) -> Result<bool, sqlx::Error> {
        let updated_result = sqlx::query!(
            "UPDATE accounts.clients
             SET retired_at = now(), previous_secret_hash = NULL,
                 previous_secret_expires_at = NULL, updated_at = now()
             WHERE id = $1 AND retired_at IS NULL",
            client_id,
        )
        .execute(executor)
        .await?;
        Ok(updated_result.rows_affected() == 1)
    }

    pub async fn find(
        &self,
        executor: impl PgExecutor<'_>,
        client_id: &str,
    ) -> Result<Option<Client>, sqlx::Error> {
        let client_row = sqlx::query_as!(
            ClientRow,
            r#"SELECT id, display_name, brand_light, brand_ink_light, brand_text_light,
                      brand_dark, brand_ink_dark, brand_text_dark, logo, secret_hash,
                      CASE WHEN previous_secret_expires_at > now() THEN previous_secret_hash END
                          AS live_previous_secret_hash,
                      redirect_uris, redirect_uri_patterns, post_sign_out_uris, backchannel_uri,
                      retired_at IS NOT NULL AS "is_retired!"
               FROM accounts.clients
               WHERE id = $1"#,
            client_id,
        )
        .fetch_optional(executor)
        .await?;
        Ok(client_row.map(Client::from))
    }

    pub async fn find_ids_with_patterns(
        &self,
        executor: impl PgExecutor<'_>,
    ) -> Result<Vec<String>, sqlx::Error> {
        sqlx::query_scalar!(
            "SELECT id FROM accounts.clients
             WHERE retired_at IS NULL AND cardinality(redirect_uri_patterns) > 0
             ORDER BY id",
        )
        .fetch_all(executor)
        .await
    }
}
