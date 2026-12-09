use askama::Template;

use crate::core::page::PageBrand;
use crate::features::account::entities::account_profile::AccountProfile;
use crate::features::account::entities::account_view::{AppRow, DeviceRow};

#[derive(Template)]
#[template(path = "pages/account/account.html")]
pub struct AccountPage<'a> {
    pub profile: AccountProfile,
    pub recovery_codes_remaining: i64,
    pub devices: Vec<DeviceRow>,
    pub apps: Vec<AppRow>,
    pub notice: Option<&'a str>,
    pub error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "pages/account/confirm_sign_out.html")]
pub struct ConfirmSignOutPage<'a> {
    pub profile: AccountProfile,
    pub heading: &'a str,
    pub explanation: &'a str,
    pub form_action: &'a str,
    pub button_label: &'a str,
    pub error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "pages/account/replace_authenticator.html")]
pub struct ReplaceAuthenticatorPage<'a> {
    pub profile: AccountProfile,
    pub qr_svg: &'a str,
    pub manual_entry_key: &'a str,
    pub error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "pages/account/new_recovery_codes.html")]
pub struct NewRecoveryCodesPage<'a> {
    pub profile: AccountProfile,
    pub recovery_codes: Vec<&'a str>,
}

#[derive(Template)]
#[template(path = "pages/account/confirm_email.html")]
pub struct ConfirmEmailPage<'a> {
    pub brand: Option<PageBrand>,
    pub current_email: &'a str,
    pub new_email: &'a str,
    pub link_token: &'a str,
    pub error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "pages/account/account_deleted.html")]
pub struct AccountDeletedPage {
    pub brand: Option<PageBrand>,
}
