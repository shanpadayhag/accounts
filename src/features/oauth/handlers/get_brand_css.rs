use axum::extract::{Path, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};

use crate::core::error::AppError;
use crate::core::state::AppState;
use crate::features::clients::actions::find_client::FindClient;

const CSS_CONTENT_TYPE: HeaderValue = HeaderValue::from_static("text/css; charset=utf-8");
const BRAND_CACHE: HeaderValue = HeaderValue::from_static("public, max-age=86400");

pub async fn get_brand_css(
    State(app_state): State<AppState>,
    Path(brand_file_name): Path<String>,
) -> Result<Response, AppError> {
    let client_id = brand_file_name
        .strip_suffix(".css")
        .ok_or(AppError::NotFound)?;
    let client = FindClient::new(&app_state.db_pool)
        .execute(client_id)
        .await?
        .filter(|found_client| !found_client.is_retired)
        .ok_or(AppError::NotFound)?;
    Ok((
        [
            (header::CONTENT_TYPE, CSS_CONTENT_TYPE),
            (header::CACHE_CONTROL, BRAND_CACHE),
        ],
        client.brand_colors.to_css(),
    )
        .into_response())
}
