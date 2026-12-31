use std::io::{self, Write};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use accounts::app;
use accounts::core::config::app_config::{AppConfig, Deployment};
use accounts::core::config::smtp_settings::{SmtpSecurity, SmtpSettings};
use accounts::core::http_client::build_http_client;
use accounts::core::logging::build_json_log_subscriber;
use accounts::core::mail_transport::build_mail_transport;
use accounts::core::security::id_token_keyring::IdTokenKeyring;
use accounts::core::security::totp::{totp_code_at_step, totp_step_at};
use accounts::core::security::totp_secret_cipher::TotpKeyring;
use accounts::core::state::AppState;
use accounts::features::invites::actions::create_invite::CreateInvite;
use accounts::features::security_log::actions::list_security_events_for_subject::ListSecurityEventsForSubject;
use accounts::features::security_log::entities::security_event::SecurityEventType;
use accounts::features::users::actions::find_user_by_email::FindUserByEmail;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, Response, StatusCode, header};
use data_encoding::BASE32_NOPAD;
use serde::Deserialize;
use sqlx::PgPool;
use tower::ServiceExt;
use tracing::subscriber::DefaultGuard;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAILPIT_API_URL: &str = "http://127.0.0.1:8025";
const MAILPIT_LOOKUP_ATTEMPTS: usize = 30;
const MAILPIT_LOOKUP_INTERVAL: Duration = Duration::from_millis(100);
const UNREACHABLE_HIBP_BASE_URL: &str = "http://127.0.0.1:9";
const TEST_TOTP_KEYS: &str = "v1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
pub const TEST_ID_TOKEN_KEYS: &str = "k1:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

pub const APP_ORIGIN: &str = "http://localhost:9123";
pub const TEST_TERMS_VERSION: &str = "test-terms-1";
pub const STRONG_PASSWORD: &str = "violet lantern drifts past seven quiet docks";
pub const TEST_CONTACT_EMAIL: &str = "owner@accounts.test";
pub const TEST_CLIENT_IP: &str = "180.191.77.129";

pub fn test_app_config() -> AppConfig {
    AppConfig {
        deployment: Deployment::Local,
        database_url: String::from("postgres://unused-in-tests"),
        app_origin: String::from(APP_ORIGIN),
        origin_secret: None,
        totp_keyring: TotpKeyring::parse(TEST_TOTP_KEYS, "v1")
            .expect("test TOTP keyring should parse"),
        id_token_keyring: IdTokenKeyring::parse(TEST_ID_TOKEN_KEYS, "k1")
            .expect("test ID token keyring should parse"),
        hibp_api_base_url: String::from(UNREACHABLE_HIBP_BASE_URL),
        smtp_settings: SmtpSettings {
            host: String::from("127.0.0.1"),
            port: 1025,
            security: SmtpSecurity::Plain,
            credentials: None,
            mail_from: "Accounts <no-reply@accounts.test>"
                .parse()
                .expect("test sender should parse"),
        },
        open_signups: false,
        terms_version: String::from(TEST_TERMS_VERSION),
        contact_email: String::from(TEST_CONTACT_EMAIL),
    }
}

pub fn build_test_app(db_pool: PgPool) -> Router {
    build_test_app_with(db_pool, test_app_config())
}

pub fn build_test_app_with(db_pool: PgPool, app_config: AppConfig) -> Router {
    let mail_transport = build_mail_transport(&app_config.smtp_settings);
    app(AppState {
        db_pool,
        app_config: Arc::new(app_config),
        http_client: build_http_client(),
        mail_transport,
    })
}

pub async fn get(test_app: Router, path: &str) -> Response<Body> {
    let request = Request::get(path)
        .body(Body::empty())
        .expect("test request should build");
    send(test_app, request).await
}

pub async fn response_text(response: Response<Body>) -> String {
    let response_bytes = to_bytes(response.into_body(), MAX_RESPONSE_BYTES)
        .await
        .expect("the body should read");
    String::from_utf8(response_bytes.to_vec()).expect("the body should be UTF-8")
}

pub async fn response_json(response: Response<Body>) -> serde_json::Value {
    serde_json::from_str(&response_text(response).await).expect("the body should be JSON")
}

pub fn header_text<'a>(response: &'a Response<Body>, header_name: &str) -> &'a str {
    response
        .headers()
        .get(header_name)
        .and_then(|header_value| header_value.to_str().ok())
        .unwrap_or_default()
}

#[derive(Clone, Default)]
pub struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl CapturedLogs {
    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("the log buffer").clone())
            .expect("logs should be UTF-8")
    }

    pub fn lines(&self) -> Vec<serde_json::Value> {
        self.text()
            .lines()
            .map(|log_line| serde_json::from_str(log_line).expect("each line should be JSON"))
            .collect()
    }
}

impl Write for CapturedLogs {
    fn write(&mut self, log_bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .expect("the log buffer")
            .extend_from_slice(log_bytes);
        Ok(log_bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'writer> MakeWriter<'writer> for CapturedLogs {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

fn keep_log_statements_listened_to() {
    static BACKGROUND_LISTENER: Once = Once::new();
    BACKGROUND_LISTENER.call_once(|| {
        tracing::subscriber::set_global_default(build_json_log_subscriber(
            EnvFilter::new("info"),
            io::sink,
        ))
        .expect("nothing else sets the global log listener in tests");
    });
}

pub fn capture_logs() -> (CapturedLogs, DefaultGuard) {
    keep_log_statements_listened_to();
    let captured_logs = CapturedLogs::default();
    let subscriber_guard = tracing::subscriber::set_default(build_json_log_subscriber(
        EnvFilter::new("info"),
        captured_logs.clone(),
    ));
    (captured_logs, subscriber_guard)
}

pub async fn send(test_app: Router, request: Request<Body>) -> Response<Body> {
    keep_log_statements_listened_to();
    test_app
        .oneshot(request)
        .await
        .expect("the app should answer")
}

pub async fn get_with_cookies(test_app: Router, path: &str, cookie_header: &str) -> Response<Body> {
    let mut request_builder = Request::get(path)
        .header("user-agent", "Accounts feature test")
        .header("x-vercel-forwarded-for", TEST_CLIENT_IP);
    if !cookie_header.is_empty() {
        request_builder = request_builder.header(header::COOKIE, cookie_header);
    }
    send(
        test_app,
        request_builder
            .body(Body::empty())
            .expect("test request should build"),
    )
    .await
}

pub fn form_request(
    path: &str,
    form_fields: &[(&str, &str)],
    cookie_header: &str,
) -> Request<Body> {
    let mut request_builder = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("user-agent", "Accounts feature test")
        .header("x-vercel-forwarded-for", TEST_CLIENT_IP);
    if !cookie_header.is_empty() {
        request_builder = request_builder.header(header::COOKIE, cookie_header);
    }
    request_builder
        .body(Body::from(
            serde_urlencoded::to_string(form_fields).expect("form fields should encode"),
        ))
        .expect("test request should build")
}

pub async fn post_form(
    test_app: Router,
    path: &str,
    form_fields: &[(&str, &str)],
    cookie_header: &str,
) -> Response<Body> {
    send(test_app, form_request(path, form_fields, cookie_header)).await
}

pub fn location(response: &Response<Body>) -> &str {
    header_text(response, "location")
}

pub fn set_cookie_headers(response: &Response<Body>) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|header_value| header_value.to_str().ok())
        .map(str::to_owned)
        .collect()
}

pub fn find_set_cookie(set_cookies: &[String], cookie_name: &str) -> String {
    set_cookies
        .iter()
        .find(|set_cookie| set_cookie.starts_with(&format!("{cookie_name}=")))
        .unwrap_or_else(|| panic!("{cookie_name} should be set, got {set_cookies:?}"))
        .clone()
}

pub fn cookie_pair(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .expect("a Set-Cookie value starts with its name and value")
        .to_owned()
}

pub fn session_cookie_header(set_cookies: &[String]) -> String {
    format!(
        "{}; {}",
        cookie_pair(&find_set_cookie(set_cookies, "__Host-accounts_access")),
        cookie_pair(&find_set_cookie(set_cookies, "__Host-accounts_refresh")),
    )
}

pub fn text_between<'a>(page_text: &'a str, start_marker: &str, end_marker: &str) -> &'a str {
    let after_start = page_text
        .split_once(start_marker)
        .unwrap_or_else(|| panic!("the page should contain {start_marker}"))
        .1;
    after_start
        .split_once(end_marker)
        .unwrap_or_else(|| panic!("the page should contain {end_marker} after {start_marker}"))
        .0
}

pub fn form_error(page_text: &str) -> String {
    let after_alert = page_text
        .split_once("role=\"alert\"")
        .expect("the page should show an error")
        .1;
    text_between(after_alert, "<p>", "</p>").to_owned()
}

pub fn unique_email() -> String {
    format!("{}@accounts.test", uuid::Uuid::new_v4())
}

pub async fn create_invite_code(db_pool: &PgPool) -> String {
    CreateInvite::new(db_pool)
        .execute()
        .await
        .expect("creating an invite should succeed")
        .invite_code
        .to_string()
}

#[derive(Deserialize)]
struct MailpitSearchResult {
    messages: Vec<MailpitMessageSummary>,
}

#[derive(Deserialize)]
struct MailpitMessageSummary {
    #[serde(rename = "ID")]
    id: String,
}

#[derive(Deserialize)]
pub struct MailpitMessage {
    #[serde(rename = "Subject")]
    pub subject: String,
    #[serde(rename = "Text")]
    pub text_body: String,
    #[serde(rename = "HTML")]
    pub html_body: String,
}

async fn search_mailpit(recipient: &str) -> Vec<String> {
    let search_result: MailpitSearchResult = build_http_client()
        .get(format!("{MAILPIT_API_URL}/api/v1/search"))
        .query(&[("query", format!("to:\"{recipient}\""))])
        .send()
        .await
        .expect("Mailpit should be running for feature tests")
        .json()
        .await
        .expect("Mailpit search should return JSON");
    search_result
        .messages
        .into_iter()
        .map(|message_summary| message_summary.id)
        .collect()
}

pub async fn wait_for_email_count(recipient: &str, expected_count: usize) -> Vec<String> {
    for _ in 0..MAILPIT_LOOKUP_ATTEMPTS {
        let message_ids = search_mailpit(recipient).await;
        if message_ids.len() >= expected_count {
            return message_ids;
        }
        tokio::time::sleep(MAILPIT_LOOKUP_INTERVAL).await;
    }
    panic!("expected {expected_count} emails for {recipient} in Mailpit");
}

pub async fn count_emails_after_a_pause(recipient: &str) -> usize {
    tokio::time::sleep(Duration::from_millis(400)).await;
    search_mailpit(recipient).await.len()
}

pub async fn read_latest_email(recipient: &str, expected_email_count: usize) -> MailpitMessage {
    let message_ids = wait_for_email_count(recipient, expected_email_count).await;
    build_http_client()
        .get(format!(
            "{MAILPIT_API_URL}/api/v1/message/{}",
            message_ids[0]
        ))
        .send()
        .await
        .expect("Mailpit message should load")
        .json()
        .await
        .expect("Mailpit message should be JSON")
}

pub async fn latest_link_token(recipient: &str, expected_email_count: usize) -> String {
    read_latest_email(recipient, expected_email_count)
        .await
        .text_body
        .split_whitespace()
        .find_map(|text_word| {
            text_word
                .split_once("?token=")
                .map(|(_, link_query)| link_query.split('&').next().unwrap_or(link_query))
        })
        .expect("the email should contain a link with a token")
        .to_owned()
}

pub async fn recorded_event_types(db_pool: &PgPool, email: &str) -> Vec<SecurityEventType> {
    let recorded_user = FindUserByEmail::new(db_pool)
        .execute(email)
        .await
        .expect("lookup should succeed")
        .expect("the account should exist");
    ListSecurityEventsForSubject::new()
        .execute(db_pool, recorded_user.security_ref)
        .await
        .expect("listing should succeed")
        .into_iter()
        .map(|security_event| security_event.event_type)
        .collect()
}

pub fn sign_up_fields<'a>(
    invite_code: &'a str,
    email: &'a str,
    password: &'a str,
) -> Vec<(&'a str, &'a str)> {
    vec![
        ("invite_code", invite_code),
        ("name", "Shan Padayhag"),
        ("email", email),
        ("password", password),
        ("age_confirmed", "yes"),
        ("terms_version", TEST_TERMS_VERSION),
    ]
}

pub struct AuthenticatorSetupStart {
    pub email: String,
    pub challenge_cookie: String,
}

pub struct SignedInPerson {
    pub email: String,
    pub session_cookies: String,
    pub browser_cookie: String,
    pub totp_secret: Vec<u8>,
    pub recovery_codes: Vec<String>,
}

pub async fn sign_up(db_pool: &PgPool, email: &str) {
    let invite_code = create_invite_code(db_pool).await;
    let sign_up_response = post_form(
        build_test_app(db_pool.clone()),
        "/sign-up",
        &sign_up_fields(&invite_code, email, STRONG_PASSWORD),
        "",
    )
    .await;
    assert_eq!(sign_up_response.status(), StatusCode::OK);
}

pub async fn start_authenticator_setup(db_pool: &PgPool) -> AuthenticatorSetupStart {
    let email = unique_email();
    sign_up(db_pool, &email).await;
    let link_token = latest_link_token(&email, 1).await;
    let verify_response = post_form(
        build_test_app(db_pool.clone()),
        "/verify-email",
        &[("token", &link_token)],
        "",
    )
    .await;
    assert_eq!(verify_response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&verify_response), "/sign-in/authenticator");
    let challenge_cookie = cookie_pair(&find_set_cookie(
        &set_cookie_headers(&verify_response),
        "__Host-accounts_challenge",
    ));
    AuthenticatorSetupStart {
        email,
        challenge_cookie,
    }
}

pub async fn read_pending_totp_secret(db_pool: &PgPool, challenge_cookie: &str) -> Vec<u8> {
    let setup_response = get_with_cookies(
        build_test_app(db_pool.clone()),
        "/sign-in/authenticator",
        challenge_cookie,
    )
    .await;
    assert_eq!(setup_response.status(), StatusCode::OK);
    let setup_page = response_text(setup_response).await;
    let manual_entry_key =
        text_between(&setup_page, "aria-label=\"Setup key\">", "</p>").replace(' ', "");
    BASE32_NOPAD
        .decode(manual_entry_key.as_bytes())
        .expect("the manual entry key should be base32")
}

fn current_totp_step() -> u64 {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock should be after 1970")
        .as_secs();
    totp_step_at(unix_seconds)
}

pub fn current_totp_code(totp_secret: &[u8]) -> String {
    totp_code_at_step(totp_secret, current_totp_step())
}

pub fn next_totp_code(totp_secret: &[u8]) -> String {
    totp_code_at_step(totp_secret, current_totp_step() + 1)
}

pub fn read_recovery_codes(recovery_codes_page: &str) -> Vec<String> {
    text_between(
        recovery_codes_page,
        "aria-label=\"Recovery codes\">",
        "</pre>",
    )
    .lines()
    .map(str::trim)
    .filter(|recovery_code| !recovery_code.is_empty())
    .map(str::to_owned)
    .collect()
}

pub async fn sign_up_with_authenticator(db_pool: &PgPool) -> SignedInPerson {
    let setup_start = start_authenticator_setup(db_pool).await;
    let totp_secret = read_pending_totp_secret(db_pool, &setup_start.challenge_cookie).await;
    let confirm_response = post_form(
        build_test_app(db_pool.clone()),
        "/sign-in/authenticator",
        &[("code", &current_totp_code(&totp_secret))],
        &setup_start.challenge_cookie,
    )
    .await;
    assert_eq!(confirm_response.status(), StatusCode::OK);
    let set_cookies = set_cookie_headers(&confirm_response);
    let recovery_codes = read_recovery_codes(&response_text(confirm_response).await);
    SignedInPerson {
        email: setup_start.email,
        session_cookies: session_cookie_header(&set_cookies),
        browser_cookie: cookie_pair(&find_set_cookie(&set_cookies, "__Host-accounts_browser")),
        totp_secret,
        recovery_codes,
    }
}

pub async fn count_rows(db_pool: &PgPool, table_name: &'static str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM accounts.{table_name}"
    )))
    .fetch_one(db_pool)
    .await
    .expect("counting rows should succeed")
}

pub async fn sign_in(
    db_pool: &PgPool,
    email: &str,
    password: &str,
    cookie_header: &str,
) -> Response<Body> {
    post_form(
        build_test_app(db_pool.clone()),
        "/sign-in",
        &[("email", email), ("password", password)],
        cookie_header,
    )
    .await
}

pub async fn sign_in_to_code_step(db_pool: &PgPool, email: &str) -> String {
    let sign_in_response = sign_in(db_pool, email, STRONG_PASSWORD, "").await;
    assert_eq!(sign_in_response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&sign_in_response), "/sign-in/code");
    cookie_pair(&find_set_cookie(
        &set_cookie_headers(&sign_in_response),
        "__Host-accounts_challenge",
    ))
}

pub async fn enter_code(
    db_pool: &PgPool,
    cookie_header: &str,
    entered_code: &str,
    should_remember_device: bool,
) -> Response<Body> {
    let mut code_fields = vec![("code", entered_code)];
    if should_remember_device {
        code_fields.push(("remember", "yes"));
    }
    post_form(
        build_test_app(db_pool.clone()),
        "/sign-in/code",
        &code_fields,
        cookie_header,
    )
    .await
}

pub async fn account_status(db_pool: &PgPool, cookie_header: &str) -> StatusCode {
    get_with_cookies(build_test_app(db_pool.clone()), "/account", cookie_header)
        .await
        .status()
}

pub fn cookie_value<'a>(cookie_header: &'a str, cookie_name: &str) -> &'a str {
    cookie_header
        .split("; ")
        .find_map(|cookie_pair| cookie_pair.strip_prefix(&format!("{cookie_name}=")))
        .unwrap_or_else(|| panic!("{cookie_name} should be in {cookie_header}"))
}

pub fn refresh_cookie_only(session_cookies: &str) -> String {
    format!(
        "__Host-accounts_refresh={}",
        cookie_value(session_cookies, "__Host-accounts_refresh")
    )
}

pub async fn run_statement(db_pool: &PgPool, statement: &'static str) {
    sqlx::query(statement)
        .execute(db_pool)
        .await
        .expect("the test statement should succeed");
}

pub fn wrong_code_for(correct_code: &str) -> String {
    correct_code
        .chars()
        .map(|code_digit| {
            let digit_value = code_digit.to_digit(10).expect("codes are digits");
            char::from_digit((digit_value + 5) % 10, 10).expect("a digit stays a digit")
        })
        .collect()
}

pub fn production_sized_pool(db_pool: &PgPool) -> PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(2))
        .after_connect(|app_connection, _connection_metadata| {
            Box::pin(async move {
                sqlx::query("SET ROLE accounts_app")
                    .execute(&mut *app_connection)
                    .await?;
                Ok(())
            })
        })
        .connect_lazy_with((*db_pool.connect_options()).clone())
}

pub async fn count_sent_account_emails(db_pool: &PgPool, email_count: i32) {
    let mut connection = db_pool
        .acquire()
        .await
        .expect("a connection should be free");
    for _ in 0..email_count {
        accounts::features::throttling::actions::count_account_email::CountAccountEmail::new()
            .execute(&mut connection)
            .await
            .expect("counting an email should succeed");
    }
}

pub const DAIBX_CALLBACK: &str = "https://dai-bx.vercel.app/backend/auth/callback";
pub const DAIBX_PREVIEW_PATTERN: &str =
    "https://dai-bx-web-*-shans-projects-a71057cb.vercel.app/backend/auth/callback";
pub const REFUSING_BACKCHANNEL: &str = "http://127.0.0.1:9/backend/auth/backchannel";
pub const CODE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub const CODE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

pub fn app_settings(
    display_name: &str,
    callback: &str,
    preview_pattern: Option<&str>,
) -> accounts::features::clients::entities::client::ClientSettings {
    let app_origin = accounts::core::page::app_origin_of(callback).to_owned();
    accounts::features::clients::entities::client::ClientSettings {
        display_name: display_name.to_owned(),
        brand_colors: accounts::features::clients::entities::brand_colors::BrandColors {
            brand_light: String::from("#2456f0"),
            brand_ink_light: String::from("#ffffff"),
            brand_text_light: String::from("#2456f0"),
            brand_dark: String::from("#6b92ff"),
            brand_ink_dark: String::from("#050b1f"),
            brand_text_dark: String::from("#7d9fff"),
        },
        logo: String::from("daibx.svg"),
        redirect_uris: vec![callback.to_owned()],
        redirect_uri_patterns: preview_pattern.map(str::to_owned).into_iter().collect(),
        post_sign_out_uris: vec![format!("{app_origin}/signed-out")],
        backchannel_uri: String::from(REFUSING_BACKCHANNEL),
    }
}

pub async fn register_app(
    db_pool: &PgPool,
    client_id: &str,
    display_name: &str,
    callback: &str,
    preview_pattern: Option<&str>,
) -> String {
    accounts::features::clients::actions::register_client::RegisterClient::new(db_pool)
        .execute(
            client_id,
            app_settings(display_name, callback, preview_pattern),
        )
        .await
        .expect("registering should succeed")
        .to_string()
}

pub async fn register_app_listening_at(
    db_pool: &PgPool,
    client_id: &str,
    display_name: &str,
    callback: &str,
    backchannel_uri: &str,
) -> String {
    let mut client_settings = app_settings(display_name, callback, None);
    client_settings.backchannel_uri = backchannel_uri.to_owned();
    accounts::features::clients::actions::register_client::RegisterClient::new(db_pool)
        .execute(client_id, client_settings)
        .await
        .expect("registering should succeed")
        .to_string()
}

pub fn test_app_state(db_pool: PgPool) -> AppState {
    let app_config = test_app_config();
    AppState {
        mail_transport: build_mail_transport(&app_config.smtp_settings),
        db_pool,
        app_config: Arc::new(app_config),
        http_client: build_http_client(),
    }
}

pub fn authorize_path(client_id: &str, redirect_uri: &str, extra_pairs: &[(&str, &str)]) -> String {
    let mut query_pairs = vec![
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("scope", "openid profile email"),
        ("state", "state-123"),
        ("nonce", "nonce-456"),
        ("code_challenge", CODE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ];
    for (extra_name, extra_value) in extra_pairs {
        query_pairs.retain(|(existing_name, _)| existing_name != extra_name);
        if !extra_value.is_empty() {
            query_pairs.push((extra_name, extra_value));
        }
    }
    format!(
        "/oauth/authorize?{}",
        serde_urlencoded::to_string(&query_pairs).expect("the query should encode")
    )
}

pub fn query_value(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    serde_urlencoded::from_str::<Vec<(String, String)>>(query)
        .ok()?
        .into_iter()
        .find(|(pair_name, _)| pair_name == name)
        .map(|(_, pair_value)| pair_value)
}

pub async fn start_app_sign_in(
    db_pool: &PgPool,
    client_id: &str,
    redirect_uri: &str,
    cookie_header: &str,
) -> String {
    let authorize_response = get_with_cookies(
        build_test_app(db_pool.clone()),
        &authorize_path(client_id, redirect_uri, &[]),
        cookie_header,
    )
    .await;
    assert_eq!(authorize_response.status(), StatusCode::SEE_OTHER);
    let sign_in_location = location(&authorize_response).to_owned();
    assert!(
        sign_in_location.starts_with("/sign-in?request="),
        "{sign_in_location}"
    );
    query_value(&sign_in_location, "request").expect("the sign-in page names the request")
}

pub async fn sign_in_to_app(
    db_pool: &PgPool,
    signed_in_person: &SignedInPerson,
    request_id: &str,
) -> Response<Body> {
    let sign_in_response = post_form(
        build_test_app(db_pool.clone()),
        "/sign-in",
        &[
            ("email", &signed_in_person.email),
            ("password", STRONG_PASSWORD),
            ("request", request_id),
        ],
        "",
    )
    .await;
    assert_eq!(
        location(&sign_in_response),
        format!("/sign-in/code?request={request_id}")
    );
    let challenge_cookie = cookie_pair(&find_set_cookie(
        &set_cookie_headers(&sign_in_response),
        "__Host-accounts_challenge",
    ));
    post_form(
        build_test_app(db_pool.clone()),
        "/sign-in/code",
        &[
            ("code", &next_totp_code(&signed_in_person.totp_secret)),
            ("request", request_id),
        ],
        &challenge_cookie,
    )
    .await
}
