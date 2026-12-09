use crate::core::error::AppError;
use crate::features::clients::entities::brand_colors::BrandColorsError;
use crate::features::clients::entities::redirect_uri_rule::RedirectUriError;
use crate::features::security_log::error::SecurityLogError;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("client id must be 2-40 characters of a-z, 0-9 and -, starting with a letter")]
    InvalidId,
    #[error("display name must be 1-60 characters")]
    InvalidDisplayName,
    #[error("logo {0} is not in assets/clients/")]
    UnknownLogo(String),
    #[error("at least one redirect URI is required")]
    NoRedirectUri,
    #[error(transparent)]
    BrandColors(#[from] BrandColorsError),
    #[error(transparent)]
    RedirectUri(#[from] RedirectUriError),
    #[error("a client with this id already exists")]
    AlreadyExists,
    #[error("no live client has this id")]
    NotFound,
    #[error("redirect URI patterns are refused in prod, but these clients have them: {0}")]
    PatternsInProd(String),
    #[error(transparent)]
    SecurityLog(#[from] SecurityLogError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

impl From<ClientError> for AppError {
    fn from(client_error: ClientError) -> Self {
        match client_error {
            ClientError::NotFound => AppError::NotFound,
            other_error => AppError::Internal(other_error.into()),
        }
    }
}
