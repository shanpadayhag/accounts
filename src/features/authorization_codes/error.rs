use crate::core::error::AppError;
use crate::features::security_log::entities::security_event::ForbiddenDetail;
use crate::features::security_log::error::SecurityLogError;

#[derive(Debug, thiserror::Error)]
pub enum AuthorizationCodeError {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    SecurityLog(#[from] SecurityLogError),
    #[error(transparent)]
    Detail(#[from] ForbiddenDetail),
}

impl From<AuthorizationCodeError> for AppError {
    fn from(authorization_code_error: AuthorizationCodeError) -> Self {
        AppError::Internal(authorization_code_error.into())
    }
}
