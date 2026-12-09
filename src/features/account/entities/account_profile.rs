pub const ACCOUNT_DELETION_CONFIRMATION: &str = "delete my account";

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct AccountProfile {
    pub name: String,
    pub email: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileChanges {
    pub name: String,
}
