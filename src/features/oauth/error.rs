use crate::core::error::AppError;
use crate::features::app_messages::error::AppMessageError;
use crate::features::authorization_codes::error::AuthorizationCodeError;
use crate::features::client_grants::error::ClientGrantError;
use crate::features::security_log::entities::security_event::ForbiddenDetail;
use crate::features::security_log::error::SecurityLogError;
use crate::features::sessions::error::SessionError;
use crate::features::users::error::UserError;

#[derive(Debug, thiserror::Error)]
pub enum OAuthError {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    AuthorizationCode(#[from] AuthorizationCodeError),
    #[error(transparent)]
    ClientGrant(#[from] ClientGrantError),
    #[error(transparent)]
    User(#[from] UserError),
    #[error(transparent)]
    Session(#[from] SessionError),
    #[error(transparent)]
    AppMessage(#[from] AppMessageError),
    #[error(transparent)]
    SecurityLog(#[from] SecurityLogError),
    #[error(transparent)]
    Detail(#[from] ForbiddenDetail),
}

impl From<OAuthError> for AppError {
    fn from(oauth_error: OAuthError) -> Self {
        AppError::Internal(oauth_error.into())
    }
}
