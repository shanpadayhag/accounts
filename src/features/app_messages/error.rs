use crate::core::error::AppError;
use crate::features::security_log::entities::security_event::ForbiddenDetail;
use crate::features::security_log::error::SecurityLogError;
use crate::features::users::error::UserError;

#[derive(Debug, thiserror::Error)]
pub enum AppMessageError {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    SecurityLog(#[from] SecurityLogError),
    #[error(transparent)]
    Detail(#[from] ForbiddenDetail),
    #[error(transparent)]
    User(#[from] UserError),
}

impl From<AppMessageError> for AppError {
    fn from(app_message_error: AppMessageError) -> Self {
        AppError::Internal(app_message_error.into())
    }
}
