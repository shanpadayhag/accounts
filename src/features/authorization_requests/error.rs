use crate::core::error::AppError;

#[derive(Debug, thiserror::Error)]
pub enum AuthorizationRequestError {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

impl From<AuthorizationRequestError> for AppError {
    fn from(request_error: AuthorizationRequestError) -> Self {
        match request_error {
            AuthorizationRequestError::Database(database_error) => {
                AppError::Internal(database_error.into())
            }
        }
    }
}
