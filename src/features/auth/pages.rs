use askama::Template;

use crate::core::page::PageBrand;

#[derive(Template)]
#[template(path = "pages/auth/sign_in.html")]
pub struct SignInPage<'a> {
    pub brand: Option<PageBrand>,
    pub email: &'a str,
    pub notice: Option<&'a str>,
    pub error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "pages/auth/sign_up.html")]
pub struct SignUpPage<'a> {
    pub brand: Option<PageBrand>,
    pub needs_invite: bool,
    pub invite_code: &'a str,
    pub name: &'a str,
    pub email: &'a str,
    pub terms_version: &'a str,
    pub error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "pages/auth/check_email.html")]
pub struct CheckEmailPage<'a> {
    pub brand: Option<PageBrand>,
    pub email: &'a str,
    pub notice: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "pages/auth/verify_email.html")]
pub struct VerifyEmailPage<'a> {
    pub brand: Option<PageBrand>,
    pub token: &'a str,
}

#[derive(Template)]
#[template(path = "pages/auth/set_up_authenticator.html")]
pub struct SetUpAuthenticatorPage<'a> {
    pub brand: Option<PageBrand>,
    pub qr_svg: &'a str,
    pub manual_entry_key: &'a str,
    pub error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "pages/auth/enter_code.html")]
pub struct EnterCodePage<'a> {
    pub brand: Option<PageBrand>,
    pub error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "pages/auth/enter_recovery_code.html")]
pub struct EnterRecoveryCodePage<'a> {
    pub brand: Option<PageBrand>,
    pub error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "pages/auth/recovery_codes.html")]
pub struct RecoveryCodesPage<'a> {
    pub brand: Option<PageBrand>,
    pub recovery_codes: Vec<&'a str>,
    pub continue_action: &'a str,
}

#[derive(Template)]
#[template(path = "pages/auth/forgot_password.html")]
pub struct ForgotPasswordPage<'a> {
    pub brand: Option<PageBrand>,
    pub email: &'a str,
    pub error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "pages/auth/forgot_password_sent.html")]
pub struct ForgotPasswordSentPage<'a> {
    pub brand: Option<PageBrand>,
    pub email: &'a str,
}

#[derive(Template)]
#[template(path = "pages/auth/reset_password.html")]
pub struct ResetPasswordPage<'a> {
    pub brand: Option<PageBrand>,
    pub token: &'a str,
    pub error: Option<&'a str>,
}
