use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::core::config::app_config::Deployment;
use crate::core::cookie::read_cookie;
use crate::core::error::AppError;
use crate::core::page::{ErrorPage, redirect_with_cookies, render_page};
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::authorization_codes::actions::issue_authorization_code::IssueAuthorizationCode;
use crate::features::authorization_requests::actions::create_authorization_request::CreateAuthorizationRequest;
use crate::features::clients::actions::find_client::FindClient;
use crate::features::oauth::entities::app_redirect::app_redirect_url;
use crate::features::oauth::entities::authorize_query::{
    AuthorizeQuery, AuthorizeRefusal, check_authorize_query,
};
use crate::features::sessions::actions::find_active_session::FindActiveSession;
use crate::features::sessions::entities::session::ACCESS_COOKIE_NAME;

const BAD_LINK_TITLE: &str = "This sign-in link doesn't work";
const BAD_LINK_MESSAGE: &str = "The app that sent you here asked in a way Accounts can't accept. Go back to the app and try signing in again.";

pub async fn get_authorize(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    request_headers: HeaderMap,
    Query(authorize_query): Query<AuthorizeQuery>,
) -> Result<Response, AppError> {
    let client = match authorize_query.client_id.as_deref() {
        Some(client_id) => {
            FindClient::new(&app_state.db_pool)
                .execute(client_id)
                .await?
        }
        None => None,
    };
    let allows_redirect_patterns = app_state.app_config.deployment != Deployment::Prod;
    let issuer = app_state.app_config.issuer();
    let new_request =
        match check_authorize_query(&authorize_query, client.as_ref(), allows_redirect_patterns) {
            Ok(new_request) => new_request,
            Err(AuthorizeRefusal::RedirectWithError {
                redirect_uri,
                error_code,
                state,
            }) => {
                let mut query_pairs = vec![("error", error_code)];
                if let Some(state) = state.as_deref() {
                    query_pairs.push(("state", state));
                }
                query_pairs.push(("iss", issuer));
                return Ok(redirect_with_cookies(
                    &app_redirect_url(&redirect_uri, &query_pairs),
                    Vec::new(),
                ));
            }
            Err(_) => {
                return Ok(render_page(
                    StatusCode::BAD_REQUEST,
                    &ErrorPage {
                        title: BAD_LINK_TITLE,
                        message: BAD_LINK_MESSAGE,
                    },
                ));
            }
        };
    let request_id = CreateAuthorizationRequest::new()
        .execute(&app_state.db_pool, &new_request)
        .await?;
    if let Some(access_token) = read_cookie(&request_headers, ACCESS_COOKIE_NAME)
        && let Some(active_session) = FindActiveSession::new()
            .execute(&app_state.db_pool, access_token)
            .await?
        && let Some(issued_code) = IssueAuthorizationCode::new(&app_state.db_pool)
            .execute(request_id, active_session.session_id, &request_context)
            .await?
    {
        return Ok(redirect_with_cookies(
            &app_redirect_url(
                &issued_code.redirect_uri,
                &[
                    ("code", &issued_code.code),
                    ("state", &issued_code.state),
                    ("iss", issuer),
                ],
            ),
            Vec::new(),
        ));
    }
    Ok(redirect_with_cookies(
        &format!("/sign-in?request={request_id}"),
        Vec::new(),
    ))
}
