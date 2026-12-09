use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, header};
use axum::middleware::Next;
use axum::response::Response;

use crate::core::error::AppError;
use crate::core::state::AppState;

const SEC_FETCH_SITE: &str = "sec-fetch-site";
const SAME_ORIGIN: &str = "same-origin";
const FORM_MEDIA_TYPE: &str = "application/x-www-form-urlencoded";

pub async fn require_same_origin_form(
    State(app_state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, AppError> {
    check_state_changing_request(
        request.method(),
        request.headers(),
        &app_state.app_config.app_origin,
    )?;
    Ok(next.run(request).await)
}

fn check_state_changing_request(
    request_method: &Method,
    request_headers: &HeaderMap,
    app_origin: &str,
) -> Result<(), AppError> {
    if is_safe_method(request_method) {
        return Ok(());
    }
    if !is_from_accounts(request_headers, app_origin) {
        return Err(AppError::Forbidden);
    }
    if !is_form_request(request_headers) {
        return Err(AppError::UnsupportedMediaType);
    }
    Ok(())
}

fn is_safe_method(request_method: &Method) -> bool {
    matches!(
        *request_method,
        Method::GET | Method::HEAD | Method::OPTIONS
    )
}

fn is_from_accounts(request_headers: &HeaderMap, app_origin: &str) -> bool {
    match read_header(request_headers, SEC_FETCH_SITE) {
        Some(fetch_site) => fetch_site == SAME_ORIGIN,
        None => read_header(request_headers, header::ORIGIN.as_str())
            .is_some_and(|request_origin| request_origin == app_origin),
    }
}

fn is_form_request(request_headers: &HeaderMap) -> bool {
    read_header(request_headers, header::CONTENT_TYPE.as_str()).is_some_and(|content_type| {
        content_type
            .split(';')
            .next()
            .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case(FORM_MEDIA_TYPE))
    })
}

fn read_header<'a>(request_headers: &'a HeaderMap, header_name: &str) -> Option<&'a str> {
    request_headers
        .get(header_name)
        .and_then(|header_value| header_value.to_str().ok())
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    const APP_ORIGIN: &str = "http://localhost:9123";

    fn headers(header_pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        header_pairs
            .iter()
            .map(|(header_name, header_value)| {
                (
                    header::HeaderName::from_static(header_name),
                    HeaderValue::from_static(header_value),
                )
            })
            .collect()
    }

    #[test]
    fn lets_safe_methods_through_without_any_headers() {
        for safe_method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(
                check_state_changing_request(&safe_method, &HeaderMap::new(), APP_ORIGIN).is_ok()
            );
        }
    }

    #[test]
    fn trusts_fetch_metadata_over_the_origin_header() {
        let request_headers = headers(&[
            ("sec-fetch-site", "cross-site"),
            ("origin", APP_ORIGIN),
            ("content-type", FORM_MEDIA_TYPE),
        ]);

        let check_result =
            check_state_changing_request(&Method::POST, &request_headers, APP_ORIGIN);

        assert!(matches!(check_result, Err(AppError::Forbidden)));
    }

    #[test]
    fn accepts_the_accounts_origin_when_fetch_metadata_is_absent() {
        let request_headers = headers(&[("origin", APP_ORIGIN), ("content-type", FORM_MEDIA_TYPE)]);

        assert!(check_state_changing_request(&Method::POST, &request_headers, APP_ORIGIN).is_ok());
    }

    #[test]
    fn refuses_a_post_with_neither_fetch_metadata_nor_origin() {
        let request_headers = headers(&[("content-type", FORM_MEDIA_TYPE)]);

        let check_result =
            check_state_changing_request(&Method::POST, &request_headers, APP_ORIGIN);

        assert!(matches!(check_result, Err(AppError::Forbidden)));
    }

    #[test]
    fn checks_the_origin_before_the_content_type() {
        let request_headers = headers(&[
            ("origin", "https://evil.example"),
            ("content-type", "text/plain"),
        ]);

        let check_result =
            check_state_changing_request(&Method::POST, &request_headers, APP_ORIGIN);

        assert!(matches!(check_result, Err(AppError::Forbidden)));
    }

    #[test]
    fn accepts_a_form_media_type_in_any_case_with_parameters() {
        let request_headers = headers(&[
            ("sec-fetch-site", "same-origin"),
            (
                "content-type",
                "Application/X-WWW-Form-Urlencoded; charset=UTF-8",
            ),
        ]);

        assert!(check_state_changing_request(&Method::POST, &request_headers, APP_ORIGIN).is_ok());
    }

    #[test]
    fn refuses_a_same_origin_json_post() {
        let request_headers = headers(&[
            ("sec-fetch-site", "same-origin"),
            ("content-type", "application/json"),
        ]);

        let check_result =
            check_state_changing_request(&Method::POST, &request_headers, APP_ORIGIN);

        assert!(matches!(check_result, Err(AppError::UnsupportedMediaType)));
    }
}
