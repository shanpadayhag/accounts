use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::core::cookie::{build_expired_host_cookie, read_cookie};
use crate::core::error::AppError;
use crate::core::page::{ErrorPage, redirect_with_cookies, render_page};
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::clients::actions::find_client::FindClient;
use crate::features::oauth::actions::end_session_from_app::EndSessionFromApp;
use crate::features::oauth::entities::app_redirect::app_redirect_url;
use crate::features::oauth::entities::end_session_query::{EndSessionQuery, read_id_token_hint};
use crate::features::sessions::actions::find_active_session::FindActiveSession;
use crate::features::sessions::entities::session::{ACCESS_COOKIE_NAME, REFRESH_COOKIE_NAME};

const SIGNED_OUT_LOCATION: &str = "/sign-in";
const BAD_LINK_TITLE: &str = "This sign-out link doesn't work";
const BAD_LINK_MESSAGE: &str = "The app that sent you here asked in a way Accounts can't accept. You may still be signed in; go to your account page to sign out.";

pub async fn get_end_session(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    request_headers: HeaderMap,
    Query(end_session_query): Query<EndSessionQuery>,
) -> Result<Response, AppError> {
    let published_keys = app_state.app_config.id_token_keyring.published_keys();
    let Some(end_session_hint) =
        end_session_query
            .id_token_hint
            .as_deref()
            .and_then(|id_token_hint| {
                read_id_token_hint(
                    id_token_hint,
                    &published_keys,
                    app_state.app_config.issuer(),
                )
            })
    else {
        return Ok(bad_link());
    };
    let client = FindClient::new(&app_state.db_pool)
        .execute(&end_session_hint.client_id)
        .await?;
    let redirect_location = match end_session_query.post_logout_redirect_uri.as_deref() {
        Some(post_logout_redirect_uri) => {
            let is_registered = client.is_some_and(|client| {
                client
                    .post_sign_out_uris
                    .iter()
                    .any(|registered_uri| registered_uri == post_logout_redirect_uri)
            });
            if !is_registered {
                return Ok(bad_link());
            }
            let state_pairs: Vec<(&str, &str)> = end_session_query
                .state
                .as_deref()
                .map(|state| ("state", state))
                .into_iter()
                .collect();
            app_redirect_url(post_logout_redirect_uri, &state_pairs)
        }
        None => String::from(SIGNED_OUT_LOCATION),
    };
    let active_session = match read_cookie(&request_headers, ACCESS_COOKIE_NAME) {
        Some(access_token) => {
            FindActiveSession::new()
                .execute(&app_state.db_pool, access_token)
                .await?
        }
        None => None,
    };
    let Some(active_session) = active_session.filter(|active_session| {
        active_session.session_id == end_session_hint.session_id
            && active_session.user_id == end_session_hint.user_id
    }) else {
        return Ok(redirect_with_cookies(&redirect_location, Vec::new()));
    };
    EndSessionFromApp::new(&app_state)
        .execute(
            &active_session,
            &end_session_hint.client_id,
            &request_context,
        )
        .await?;
    Ok(redirect_with_cookies(
        &redirect_location,
        vec![
            build_expired_host_cookie(ACCESS_COOKIE_NAME),
            build_expired_host_cookie(REFRESH_COOKIE_NAME),
        ],
    ))
}

fn bad_link() -> Response {
    render_page(
        StatusCode::BAD_REQUEST,
        &ErrorPage {
            title: BAD_LINK_TITLE,
            message: BAD_LINK_MESSAGE,
        },
    )
}
