use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue, header};
use axum::middleware::Next;
use axum::response::Response;

const PAGE_POLICY: HeaderValue = HeaderValue::from_static(
    "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
);
const NEVER_STORE: HeaderValue = HeaderValue::from_static("no-store");
const NO_REFERRER: HeaderValue = HeaderValue::from_static("no-referrer");
const NO_TYPE_SNIFFING: HeaderValue = HeaderValue::from_static("nosniff");
const REFERRER_POLICY: HeaderName = HeaderName::from_static("referrer-policy");

pub async fn add_response_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let response_headers = response.headers_mut();
    response_headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(PAGE_POLICY);
    response_headers
        .entry(header::CACHE_CONTROL)
        .or_insert(NEVER_STORE);
    response_headers.insert(REFERRER_POLICY, NO_REFERRER);
    response_headers.insert(header::X_CONTENT_TYPE_OPTIONS, NO_TYPE_SNIFFING);
    response
}

pub fn page_policy_allowing_redirect_to(app_origin: &str) -> Option<HeaderValue> {
    let is_plain_origin = app_origin.bytes().all(|origin_byte| {
        origin_byte.is_ascii_alphanumeric() || matches!(origin_byte, b'.' | b':' | b'/' | b'-')
    });
    if !is_plain_origin {
        return None;
    }
    HeaderValue::from_str(&format!(
        "default-src 'self'; base-uri 'none'; form-action 'self' {app_origin}; frame-ancestors 'none'"
    ))
    .ok()
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn lets_a_form_end_at_the_apps_origin() {
        assert_eq!(
            page_policy_allowing_redirect_to("https://dai-bx.vercel.app")
                .expect("a plain origin is allowed")
                .to_str()
                .expect("ASCII"),
            "default-src 'self'; base-uri 'none'; form-action 'self' https://dai-bx.vercel.app; frame-ancestors 'none'"
        );
    }

    #[test]
    fn refuses_an_origin_that_could_add_a_directive() {
        assert!(page_policy_allowing_redirect_to("https://a.example; script-src *").is_none());
    }
}
