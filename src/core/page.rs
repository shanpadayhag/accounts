use askama::Template;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::core::middlewares::response_headers::page_policy_allowing_redirect_to;

const HTML_CONTENT_TYPE: HeaderValue = HeaderValue::from_static("text/html; charset=utf-8");

pub fn render_page(status_code: StatusCode, page: &impl Template) -> Response {
    match page.render() {
        Ok(page_html) => (
            status_code,
            [(header::CONTENT_TYPE, HTML_CONTENT_TYPE)],
            page_html,
        )
            .into_response(),
        Err(render_error) => {
            tracing::error!(error = %render_error, "page failed to render");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Template)]
#[template(path = "pages/not_found.html")]
pub struct NotFoundPage;

#[derive(Template)]
#[template(path = "pages/server_error.html")]
pub struct ServerErrorPage;

#[derive(Template)]
#[template(path = "pages/error.html")]
pub struct ErrorPage<'a> {
    pub title: &'a str,
    pub message: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageBrand {
    pub request_id: String,
    pub client_id: String,
    pub display_name: String,
    pub logo: String,
    pub app_origin: String,
}

pub fn app_origin_of(redirect_uri: &str) -> &str {
    let after_scheme = redirect_uri
        .find("://")
        .map_or(0, |scheme_end| scheme_end + 3);
    let origin_end = redirect_uri[after_scheme..]
        .find('/')
        .map_or(redirect_uri.len(), |path_start| after_scheme + path_start);
    &redirect_uri[..origin_end]
}

pub fn allowing_redirect_to_app(mut response: Response, app_origin: Option<&str>) -> Response {
    if let Some(page_policy) = app_origin.and_then(page_policy_allowing_redirect_to) {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, page_policy);
    }
    response
}

pub fn redirect_with_cookies(location: &str, set_cookie_values: Vec<HeaderValue>) -> Response {
    let mut response = (
        StatusCode::SEE_OTHER,
        [(header::LOCATION, location.to_owned())],
    )
        .into_response();
    append_cookies(&mut response, set_cookie_values);
    response
}

pub fn render_page_with_cookies(
    status_code: StatusCode,
    page: &impl Template,
    set_cookie_values: Vec<HeaderValue>,
) -> Response {
    let mut response = render_page(status_code, page);
    append_cookies(&mut response, set_cookie_values);
    response
}

fn append_cookies(response: &mut Response, set_cookie_values: Vec<HeaderValue>) {
    for set_cookie_value in set_cookie_values {
        response
            .headers_mut()
            .append(header::SET_COOKIE, set_cookie_value);
    }
}

pub fn with_request_query(path: &str, brand: Option<&PageBrand>) -> String {
    match brand {
        Some(page_brand) => format!("{path}?request={}", page_brand.request_id),
        None => path.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_the_origin_from_a_redirect_uri() {
        assert_eq!(
            app_origin_of("https://dai-bx.vercel.app/backend/auth/callback"),
            "https://dai-bx.vercel.app"
        );
        assert_eq!(
            app_origin_of("http://localhost:3000/backend/auth/callback"),
            "http://localhost:3000"
        );
    }
}
