use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::core::page::{ErrorPage, NotFoundPage, ServerErrorPage, render_page};

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("not found")]
    NotFound,
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("unauthorized")]
    Unauthorized,
    #[error("forbidden")]
    Forbidden,
    #[error("content type must be a form post")]
    UnsupportedMediaType,
    #[error("too many attempts")]
    TooManyRequests { retry_after_seconds: u64 },
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            AppError::NotFound => render_page(StatusCode::NOT_FOUND, &NotFoundPage),
            AppError::Validation(validation_message) => render_page(
                StatusCode::UNPROCESSABLE_ENTITY,
                &ErrorPage {
                    title: "That didn't work",
                    message: &validation_message,
                },
            ),
            AppError::BadRequest(request_message) => render_page(
                StatusCode::BAD_REQUEST,
                &ErrorPage {
                    title: "That request didn't work",
                    message: &request_message,
                },
            ),
            AppError::Unauthorized => {
                (StatusCode::SEE_OTHER, [(header::LOCATION, "/sign-in")]).into_response()
            }
            AppError::Forbidden => render_page(
                StatusCode::FORBIDDEN,
                &ErrorPage {
                    title: "That form came from somewhere else",
                    message: "For your safety, Accounts only takes forms sent from its own pages. Go back and try again from Accounts.",
                },
            ),
            AppError::UnsupportedMediaType => render_page(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                &ErrorPage {
                    title: "That request didn't work",
                    message: "Accounts only takes forms sent from its own pages.",
                },
            ),
            AppError::TooManyRequests {
                retry_after_seconds,
            } => {
                let mut response = render_page(
                    StatusCode::TOO_MANY_REQUESTS,
                    &ErrorPage {
                        title: "Too many attempts",
                        message: "Wait a few minutes, then try again.",
                    },
                );
                if let Ok(retry_after) = retry_after_seconds.max(1).to_string().parse() {
                    response
                        .headers_mut()
                        .insert(header::RETRY_AFTER, retry_after);
                }
                response
            }
            AppError::Internal(internal_error) => {
                tracing::error!(error = %internal_error, "request failed");
                render_page(StatusCode::INTERNAL_SERVER_ERROR, &ServerErrorPage)
            }
        }
    }
}

pub async fn answer_not_found() -> AppError {
    AppError::NotFound
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::logging::test_capture::capture_logs;

    struct ErrorWithPrivateDetail;

    impl std::fmt::Display for ErrorWithPrivateDetail {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("the query failed")
        }
    }

    impl std::fmt::Debug for ErrorWithPrivateDetail {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("Key (email)=(private.person@accounts.test) already exists")
        }
    }

    impl std::error::Error for ErrorWithPrivateDetail {}

    #[test]
    fn logs_an_internal_error_without_its_debug_detail() {
        let (captured_logs, _subscriber_guard) = capture_logs();

        let response =
            AppError::Internal(anyhow::Error::new(ErrorWithPrivateDetail)).into_response();

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let log_text = captured_logs.text();
        assert!(log_text.contains("the query failed"));
        assert!(!log_text.contains("private.person"));
    }

    #[test]
    fn answers_not_found_with_404() {
        assert_eq!(
            AppError::NotFound.into_response().status(),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn tells_the_client_when_to_retry_after_too_many_attempts() {
        let response = AppError::TooManyRequests {
            retry_after_seconds: 0,
        }
        .into_response();

        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "1");
    }
}
