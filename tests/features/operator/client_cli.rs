use std::process::{Command, Output};

use sqlx::PgPool;

fn database_url(db_pool: &PgPool) -> String {
    let server_url = std::env::var("DATABASE_URL").expect("the tests should have a DATABASE_URL");
    let (server_address, _) = server_url
        .rsplit_once('/')
        .expect("DATABASE_URL should name a database");
    let database_name = db_pool
        .connect_options()
        .get_database()
        .expect("the test pool should name its database")
        .to_owned();
    format!("{server_address}/{database_name}")
}

pub fn run_operator(db_pool: &PgPool, cli_arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_operator"))
        .args(cli_arguments)
        .env("DATABASE_URL", database_url(db_pool))
        .output()
        .expect("the operator CLI should run")
}

fn printed_line<'a>(cli_output: &'a str, line_prefix: &str) -> Option<&'a str> {
    cli_output
        .lines()
        .find_map(|output_line| output_line.strip_prefix(line_prefix))
}

fn daibx_flags(colors: &'static str) -> Vec<&'static str> {
    vec![
        "--name",
        "DaiBX",
        "--logo",
        "daibx.svg",
        "--colors",
        colors,
        "--redirect-uri",
        "https://dai-bx.vercel.app/backend/auth/callback",
        "--post-sign-out-uri",
        "https://dai-bx.vercel.app/signed-out",
        "--backchannel-uri",
        "https://dai-bx.vercel.app/backend/auth/backchannel",
    ]
}

const DAIBX_COLORS: &str = "#2456f0,#ffffff,#2456f0,#6b92ff,#050b1f,#7d9fff";

#[sqlx::test]
async fn creates_a_client_and_prints_its_secret_once(db_pool: PgPool) {
    let cli_output = run_operator(
        &db_pool,
        &[
            ["client", "create", "daibx"].as_slice(),
            &daibx_flags(DAIBX_COLORS),
        ]
        .concat(),
    );

    assert!(cli_output.status.success(), "{cli_output:?}");
    let printed_output = String::from_utf8_lossy(&cli_output.stdout);
    let client_secret =
        printed_line(&printed_output, "Client secret: ").expect("the CLI should print the secret");
    let stored_hash: Vec<u8> =
        sqlx::query_scalar("SELECT secret_hash FROM accounts.clients WHERE id = 'daibx'")
            .fetch_one(&db_pool)
            .await
            .expect("the client should be stored");
    assert_eq!(stored_hash.len(), 32);
    assert_ne!(stored_hash, client_secret.as_bytes());
}

#[sqlx::test]
async fn refuses_brand_colors_below_the_contrast_floor(db_pool: PgPool) {
    let cli_output = run_operator(
        &db_pool,
        &[
            ["client", "create", "study-aid"].as_slice(),
            &daibx_flags("#dbb93e,#ffffff,#785c00,#dbb93e,#1d1700,#e3c45e"),
        ]
        .concat(),
    );

    assert_eq!(cli_output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&cli_output.stderr).contains("below 4.5:1"));
    let client_count: i64 = sqlx::query_scalar("SELECT count(*) FROM accounts.clients")
        .fetch_one(&db_pool)
        .await
        .expect("count should succeed");
    assert_eq!(client_count, 0);
}

#[sqlx::test]
async fn rotates_updates_and_retires_a_client(db_pool: PgPool) {
    run_operator(
        &db_pool,
        &[
            ["client", "create", "daibx"].as_slice(),
            &daibx_flags(DAIBX_COLORS),
        ]
        .concat(),
    );

    let rotate_output = run_operator(&db_pool, &["client", "rotate-secret", "daibx"]);
    assert!(rotate_output.status.success(), "{rotate_output:?}");
    assert!(
        printed_line(
            &String::from_utf8_lossy(&rotate_output.stdout),
            "Client secret: "
        )
        .is_some()
    );

    let update_output = run_operator(
        &db_pool,
        &[
            ["client", "update", "daibx"].as_slice(),
            &daibx_flags(DAIBX_COLORS),
        ]
        .concat(),
    );
    assert!(update_output.status.success(), "{update_output:?}");

    let retire_output = run_operator(&db_pool, &["client", "retire", "daibx"]);
    assert!(retire_output.status.success(), "{retire_output:?}");

    let logged_events: Vec<String> =
        sqlx::query_scalar("SELECT event_type::text FROM accounts.security_events ORDER BY id")
            .fetch_all(&db_pool)
            .await
            .expect("events should load");
    assert_eq!(
        logged_events,
        [
            "client_registered",
            "client_changed",
            "client_changed",
            "client_retired"
        ]
    );
}

#[sqlx::test]
async fn prints_usage_for_an_unknown_command(db_pool: PgPool) {
    let cli_output = run_operator(&db_pool, &["client", "delete", "daibx"]);

    assert_eq!(cli_output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&cli_output.stderr).contains("usage:"));
}
