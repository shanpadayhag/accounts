use askama::Template;

use crate::core::page::PageBrand;
use crate::features::legal::entities::privacy_notice::{NoticeCookie, ServiceProvider, StoredItem};

#[derive(Template)]
#[template(path = "pages/legal/privacy.html")]
pub struct PrivacyPage<'a> {
    pub brand: Option<PageBrand>,
    pub contact_email: &'a str,
    pub stored_items: &'static [StoredItem],
    pub service_providers: &'static [ServiceProvider],
    pub cookies: &'static [NoticeCookie],
}

#[derive(Template)]
#[template(path = "pages/legal/terms.html")]
pub struct TermsPage<'a> {
    pub brand: Option<PageBrand>,
    pub contact_email: &'a str,
    pub terms_version: &'a str,
}
