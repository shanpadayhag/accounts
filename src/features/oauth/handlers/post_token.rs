use axum::Json;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::core::error::AppError;
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::clients::actions::find_client::FindClient;
use crate::features::oauth::actions::exchange_code_for_id_token::{
    ExchangeCodeForIdToken, TokenExchange,
};
use crate::features::oauth::entities::id_token_claims::ID_TOKEN_VALID_FOR_SECONDS;
use crate::features::oauth::entities::token_request::{
    ClientCredentials, TokenForm, TokenRequestRefusal, check_token_form, parse_basic_credentials,
};
use crate::features::throttling::actions::check_attempt_allowed::CheckAttemptAllowed;
use crate::features::throttling::actions::record_failed_attempt::RecordFailedAttempt;
use crate::features::throttling::entities::throttle_attempt::{ThrottleAttempt, ThrottleScope};
use crate::features::throttling::error::ThrottleError;

const NO_STORE: HeaderValue = HeaderValue::from_static("no-store");
const BASIC_CHALLENGE: HeaderValue = HeaderValue::from_static("Basic realm=\"accounts\"");

pub async fn post_token(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    request_headers: HeaderMap,
    token_form: Result<Form<TokenForm>, FormRejection>,
) -> Result<Response, AppError> {
    let Some(client_credentials) = request_headers
        .get(header::AUTHORIZATION)
        .and_then(|header_value| header_value.to_str().ok())
        .and_then(parse_basic_credentials)
    else {
        return Ok(invalid_client());
    };
    let throttle_attempt = ThrottleAttempt {
        scope: ThrottleScope::ClientAuth,
        account_key: client_credentials.client_id.clone(),
        client_ip: request_context.client_ip,
        has_valid_remembered_device: false,
    };
    match CheckAttemptAllowed::new(&app_state.db_pool)
        .execute(&throttle_attempt)
        .await
    {
        Ok(()) => {}
        Err(ThrottleError::Blocked {
            retry_after_seconds,
        }) => return Ok(too_many_attempts(retry_after_seconds)),
        Err(throttle_error) => return Err(throttle_error.into()),
    }
    if !is_authentic_client(&app_state, &client_credentials).await? {
        RecordFailedAttempt::new(&app_state.db_pool)
            .execute(&throttle_attempt)
            .await?;
        return Ok(invalid_client());
    }
    let Ok(Form(token_form)) = token_form else {
        return Ok(token_error(StatusCode::BAD_REQUEST, "invalid_request"));
    };
    let code_grant = match check_token_form(token_form, &client_credentials.client_id) {
        Ok(code_grant) => code_grant,
        Err(TokenRequestRefusal::InvalidRequest) => {
            return Ok(token_error(StatusCode::BAD_REQUEST, "invalid_request"));
        }
        Err(TokenRequestRefusal::UnsupportedGrantType) => {
            return Ok(token_error(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
            ));
        }
    };
    let token_exchange = ExchangeCodeForIdToken::new(&app_state)
        .execute(&client_credentials.client_id, &code_grant, &request_context)
        .await?;
    Ok(match token_exchange {
        TokenExchange::Issued { id_token } => (
            [(header::CACHE_CONTROL, NO_STORE)],
            Json(json!({
                "id_token": id_token,
                "token_type": "Bearer",
                "expires_in": ID_TOKEN_VALID_FOR_SECONDS,
            })),
        )
            .into_response(),
        TokenExchange::InvalidGrant => token_error(StatusCode::BAD_REQUEST, "invalid_grant"),
    })
}

async fn is_authentic_client(
    app_state: &AppState,
    client_credentials: &ClientCredentials,
) -> Result<bool, AppError> {
    let client = FindClient::new(&app_state.db_pool)
        .execute(&client_credentials.client_id)
        .await?;
    Ok(client.is_some_and(|client| {
        !client.is_retired && client.secret_matches(&client_credentials.client_secret)
    }))
}

fn token_error(status_code: StatusCode, error_code: &str) -> Response {
    (
        status_code,
        [(header::CACHE_CONTROL, NO_STORE)],
        Json(json!({ "error": error_code })),
    )
        .into_response()
}

fn invalid_client() -> Response {
    let mut response = token_error(StatusCode::UNAUTHORIZED, "invalid_client");
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, BASIC_CHALLENGE);
    response
}

fn too_many_attempts(retry_after_seconds: u64) -> Response {
    let mut response = token_error(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable");
    if let Ok(retry_after) = HeaderValue::from_str(&retry_after_seconds.max(1).to_string()) {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, retry_after);
    }
    response
}
