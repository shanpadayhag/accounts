use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;

use crate::core::page::render_page;
use crate::core::state::AppState;
use crate::features::legal::pages::TermsPage;

pub async fn get_terms_page(State(app_state): State<AppState>) -> Response {
    render_page(
        StatusCode::OK,
        &TermsPage {
            brand: None,
            contact_email: &app_state.app_config.contact_email,
            terms_version: &app_state.app_config.terms_version,
        },
    )
}
