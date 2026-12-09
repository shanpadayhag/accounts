use axum::extract::{Request, State};
use axum::http::{HeaderValue, header};
use axum::middleware::Next;
use axum::response::Response;

use crate::core::cookie::{build_expired_host_cookie, read_cookie};
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::auth::actions::refresh_tokens::RefreshTokens;
use crate::features::auth::error::AuthError;
use crate::features::sessions::entities::session::{ACCESS_COOKIE_NAME, REFRESH_COOKIE_NAME};

pub async fn renew_expired_access(
    State(app_state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let request_headers = request.headers();
    let has_access_token = read_cookie(request_headers, ACCESS_COOKIE_NAME).is_some();
    let Some(refresh_token) = read_cookie(request_headers, REFRESH_COOKIE_NAME)
        .filter(|_| !has_access_token)
        .map(str::to_owned)
    else {
        return next.run(request).await;
    };
    let request_context = RequestContext {
        client_ip: request
            .extensions()
            .get::<crate::core::middlewares::client_ip::ClientIp>()
            .and_then(|client_ip| client_ip.0),
        user_agent: request
            .headers()
            .get(header::USER_AGENT)
            .and_then(|header_value| header_value.to_str().ok())
            .map(str::to_owned),
    };
    let set_cookie_values = match RefreshTokens::new(&app_state)
        .execute(&refresh_token, &request_context)
        .await
    {
        Ok(session_tokens) => {
            let cookie_pair = format!(
                "{ACCESS_COOKIE_NAME}={}",
                session_tokens.access_token.as_str()
            );
            if let Ok(cookie_header) = HeaderValue::from_str(&cookie_pair) {
                request.headers_mut().append(header::COOKIE, cookie_header);
            }
            session_tokens.to_set_cookie_values().to_vec()
        }
        Err(AuthError::Internal(internal_error)) => {
            tracing::error!(error = %internal_error, "session renewal failed");
            Vec::new()
        }
        Err(_) => vec![
            build_expired_host_cookie(ACCESS_COOKIE_NAME),
            build_expired_host_cookie(REFRESH_COOKIE_NAME),
        ],
    };
    let mut response = next.run(request).await;
    for set_cookie_value in set_cookie_values {
        response
            .headers_mut()
            .append(header::SET_COOKIE, set_cookie_value);
    }
    response
}
