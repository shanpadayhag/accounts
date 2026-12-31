use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;

use crate::core::page::render_page;
use crate::core::state::AppState;
use crate::features::legal::entities::privacy_notice::{
    NOTICE_COOKIES, SERVICE_PROVIDERS, STORED_ITEMS,
};
use crate::features::legal::pages::PrivacyPage;

pub async fn get_privacy_page(State(app_state): State<AppState>) -> Response {
    render_page(
        StatusCode::OK,
        &PrivacyPage {
            brand: None,
            contact_email: &app_state.app_config.contact_email,
            stored_items: STORED_ITEMS,
            service_providers: SERVICE_PROVIDERS,
            cookies: NOTICE_COOKIES,
        },
    )
}
