use crate::core::error::AppError;

#[derive(Debug, thiserror::Error)]
pub enum ClientGrantError {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

impl From<ClientGrantError> for AppError {
    fn from(client_grant_error: ClientGrantError) -> Self {
        match client_grant_error {
            ClientGrantError::Database(database_error) => AppError::Internal(database_error.into()),
        }
    }
}
