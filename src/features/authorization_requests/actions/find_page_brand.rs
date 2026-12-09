use sqlx::PgPool;

use crate::core::page::{PageBrand, app_origin_of};
use crate::features::authorization_requests::actions::find_live_authorization_request::FindLiveAuthorizationRequest;
use crate::features::authorization_requests::error::AuthorizationRequestError;

pub struct FindPageBrand<'a> {
    db_pool: &'a PgPool,
    find_live_authorization_request: FindLiveAuthorizationRequest,
}

impl<'a> FindPageBrand<'a> {
    pub fn new(db_pool: &'a PgPool) -> Self {
        Self {
            db_pool,
            find_live_authorization_request: FindLiveAuthorizationRequest::new(),
        }
    }

    pub async fn execute(
        &self,
        request_id: Option<&str>,
    ) -> Result<Option<PageBrand>, AuthorizationRequestError> {
        Ok(self
            .find_live_authorization_request
            .execute(self.db_pool, request_id)
            .await?
            .map(|authorization_request| PageBrand {
                request_id: authorization_request.id.to_string(),
                client_id: authorization_request.client_id,
                display_name: authorization_request.client_display_name,
                logo: authorization_request.client_logo,
                app_origin: app_origin_of(&authorization_request.redirect_uri).to_owned(),
            }))
    }
}
