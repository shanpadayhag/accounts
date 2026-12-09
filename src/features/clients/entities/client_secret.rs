use zeroize::Zeroizing;

use crate::core::security::opaque_token::{TokenHash, generate_opaque_token, hash_opaque_token};

pub const PREVIOUS_SECRET_VALID_FOR_SECONDS: i64 = 24 * 60 * 60;

pub struct NewClientSecret {
    pub secret: Zeroizing<String>,
    pub secret_hash: TokenHash,
}

pub fn generate_client_secret() -> NewClientSecret {
    let secret = generate_opaque_token();
    let secret_hash = hash_opaque_token(&secret);
    NewClientSecret {
        secret,
        secret_hash,
    }
}
