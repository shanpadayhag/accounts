use sqlx::PgExecutor;
use uuid::Uuid;

use crate::features::authorization_requests::data_sources::postgres::authorization_request_source::PostgresAuthorizationRequestSource;
use crate::features::authorization_requests::entities::authorization_request::AuthorizationRequest;
use crate::features::authorization_requests::error::AuthorizationRequestError;

#[derive(Default)]
pub struct FindLiveAuthorizationRequest {
    postgres_authorization_request_source: PostgresAuthorizationRequestSource,
}

impl FindLiveAuthorizationRequest {
    pub fn new() -> Self {
        Self {
            postgres_authorization_request_source: PostgresAuthorizationRequestSource,
        }
    }

    pub async fn execute(
        &self,
        executor: impl PgExecutor<'_>,
        request_id: Option<&str>,
    ) -> Result<Option<AuthorizationRequest>, AuthorizationRequestError> {
        let Some(request_id) =
            request_id.and_then(|request_text| Uuid::parse_str(request_text.trim()).ok())
        else {
            return Ok(None);
        };
        Ok(self
            .postgres_authorization_request_source
            .find_live(executor, request_id)
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;

    use super::*;
    use crate::features::authorization_requests::actions::create_authorization_request::CreateAuthorizationRequest;
    use crate::features::authorization_requests::entities::authorization_request::NewAuthorizationRequest;
    use crate::features::clients::actions::check_client_settings::tests::daibx_settings;
    use crate::features::clients::actions::register_client::RegisterClient;
    use crate::features::clients::actions::retire_client::RetireClient;

    async fn create_daibx_request(db_pool: &PgPool) -> Uuid {
        RegisterClient::new(db_pool)
            .execute("daibx", daibx_settings())
            .await
            .expect("registration should succeed");
        CreateAuthorizationRequest::new()
            .execute(
                db_pool,
                &NewAuthorizationRequest {
                    client_id: String::from("daibx"),
                    redirect_uri: String::from("https://dai-bx.vercel.app/backend/auth/callback"),
                    state: String::from("state-1"),
                    nonce: String::from("nonce-1"),
                    code_challenge: String::from("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
                },
            )
            .await
            .expect("the request should be stored")
    }

    #[sqlx::test]
    async fn finds_a_live_request_with_its_client(db_pool: PgPool) {
        let request_id = create_daibx_request(&db_pool).await;

        let found_request = FindLiveAuthorizationRequest::new()
            .execute(&db_pool, Some(&request_id.to_string()))
            .await
            .expect("lookup should succeed")
            .expect("the request should be live");

        assert_eq!(found_request.client_display_name, "DaiBX");
        assert_eq!(found_request.client_logo, "daibx.svg");
    }

    #[sqlx::test]
    async fn ignores_expired_malformed_and_retired_client_requests(db_pool: PgPool) {
        let request_id = create_daibx_request(&db_pool).await;
        let find_request = FindLiveAuthorizationRequest::new();

        assert!(
            find_request
                .execute(&db_pool, Some("not-a-uuid"))
                .await
                .expect("runs")
                .is_none()
        );
        assert!(
            find_request
                .execute(&db_pool, None)
                .await
                .expect("runs")
                .is_none()
        );

        RetireClient::new(&db_pool)
            .execute("daibx")
            .await
            .expect("retiring works");
        assert!(
            find_request
                .execute(&db_pool, Some(&request_id.to_string()))
                .await
                .expect("runs")
                .is_none()
        );
    }

    #[sqlx::test]
    async fn ignores_a_request_past_its_ten_minutes(db_pool: PgPool) {
        let request_id = create_daibx_request(&db_pool).await;
        sqlx::query(
            "UPDATE accounts.authorization_requests SET expires_at = now() - interval '1 second'",
        )
        .execute(&db_pool)
        .await
        .expect("expiry should apply");

        assert!(
            FindLiveAuthorizationRequest::new()
                .execute(&db_pool, Some(&request_id.to_string()))
                .await
                .expect("runs")
                .is_none()
        );
    }
}
