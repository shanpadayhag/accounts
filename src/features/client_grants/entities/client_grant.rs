use crate::core::utc_instant::UtcInstant;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientGrant {
    pub client_id: String,
    pub display_name: String,
    pub logo: String,
    pub first_used_at: UtcInstant,
    pub last_used_at: UtcInstant,
}
