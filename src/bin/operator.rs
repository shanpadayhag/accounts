use std::collections::HashMap;
use std::env;
use std::process::ExitCode;
use std::time::Duration;

use accounts::core::database::database_connect_options;
use accounts::features::app_messages::actions::list_app_messages::ListAppMessages;
use accounts::features::app_messages::entities::app_message::{AppMessageKind, AppMessageState};
use accounts::features::clients::actions::register_client::RegisterClient;
use accounts::features::clients::actions::retire_client::RetireClient;
use accounts::features::clients::actions::rotate_client_secret::RotateClientSecret;
use accounts::features::clients::actions::update_client::UpdateClient;
use accounts::features::clients::entities::brand_colors::BrandColors;
use accounts::features::clients::entities::client::ClientSettings;
use accounts::features::invites::actions::create_invite::CreateInvite;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

const USAGE: &str = "usage:
  operator migrate
  operator client create <id> <client flags>
  operator client update <id> <client flags>
  operator client rotate-secret <id>
  operator client retire <id>
  operator invite create
  operator messages pending
  operator messages failed

client flags:
  --name <display name>
  --logo <file in assets/clients/>
  --colors <brand,brand-ink,brand-text light>,<brand,brand-ink,brand-text dark>
  --redirect-uri <uri>            repeatable, at least one
  --redirect-uri-pattern <uri>    repeatable, dev only
  --post-sign-out-uri <uri>       repeatable
  --backchannel-uri <uri>

Connects with DATABASE_URL.";
const DATABASE_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);
const SINGLE_VALUE_FLAGS: [&str; 4] = ["--name", "--logo", "--colors", "--backchannel-uri"];
const REPEATABLE_FLAGS: [&str; 3] = [
    "--redirect-uri",
    "--redirect-uri-pattern",
    "--post-sign-out-uri",
];

#[tokio::main]
async fn main() -> ExitCode {
    let cli_arguments: Vec<String> = env::args().skip(1).collect();
    let argument_words: Vec<&str> = cli_arguments.iter().map(String::as_str).collect();
    let command_result = match argument_words.as_slice() {
        ["migrate"] => run_migrations().await,
        ["client", "create", client_id, client_flags @ ..] => {
            create_client(client_id, client_flags).await
        }
        ["client", "update", client_id, client_flags @ ..] => {
            update_client(client_id, client_flags).await
        }
        ["client", "rotate-secret", client_id] => rotate_client_secret(client_id).await,
        ["client", "retire", client_id] => retire_client(client_id).await,
        ["invite", "create"] => create_invite().await,
        ["messages", "pending"] => list_messages(AppMessageState::Pending).await,
        ["messages", "failed"] => list_messages(AppMessageState::Failed).await,
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match command_result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure_message) => {
            eprintln!("{failure_message}");
            ExitCode::from(1)
        }
    }
}

async fn connect() -> Result<PgPool, String> {
    let database_url = env::var("DATABASE_URL")
        .ok()
        .filter(|database_url| !database_url.trim().is_empty())
        .ok_or_else(|| String::from("DATABASE_URL must be set"))?;
    let connect_options = database_connect_options(&database_url)
        .map_err(|address_error| address_error.to_string())?;
    PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(DATABASE_ACQUIRE_TIMEOUT)
        .connect_with(connect_options)
        .await
        .map_err(|connect_error| format!("could not connect: {connect_error}"))
}

async fn run_migrations() -> Result<(), String> {
    let db_pool = connect().await?;
    sqlx::migrate!()
        .run(&db_pool)
        .await
        .map_err(|migrate_error| format!("migrations failed: {migrate_error}"))?;
    println!("migrations are up to date");
    Ok(())
}

async fn create_client(client_id: &str, client_flags: &[&str]) -> Result<(), String> {
    let client_settings = parse_client_settings(client_flags)?;
    let db_pool = connect().await?;
    let client_secret = RegisterClient::new(&db_pool)
        .execute(client_id, client_settings)
        .await
        .map_err(|client_error| format!("could not create the client: {client_error}"))?;
    println!("Client id: {client_id}");
    println!("Client secret: {}", client_secret.as_str());
    println!("Store the secret in the app's environment now. This is the only time it's shown.");
    Ok(())
}

async fn update_client(client_id: &str, client_flags: &[&str]) -> Result<(), String> {
    let client_settings = parse_client_settings(client_flags)?;
    let db_pool = connect().await?;
    UpdateClient::new(&db_pool)
        .execute(client_id, client_settings)
        .await
        .map_err(|client_error| format!("could not update the client: {client_error}"))?;
    println!("Client {client_id} updated.");
    Ok(())
}

async fn rotate_client_secret(client_id: &str) -> Result<(), String> {
    let db_pool = connect().await?;
    let client_secret = RotateClientSecret::new(&db_pool)
        .execute(client_id)
        .await
        .map_err(|client_error| format!("could not rotate the secret: {client_error}"))?;
    println!("Client secret: {}", client_secret.as_str());
    println!(
        "The previous secret keeps working for 24 hours. This is the only time the new one is shown."
    );
    Ok(())
}

async fn retire_client(client_id: &str) -> Result<(), String> {
    let db_pool = connect().await?;
    RetireClient::new(&db_pool)
        .execute(client_id)
        .await
        .map_err(|client_error| format!("could not retire the client: {client_error}"))?;
    println!("Client {client_id} retired. It can no longer start sign-ins or swap codes.");
    Ok(())
}

async fn create_invite() -> Result<(), String> {
    let db_pool = connect().await?;
    let created_invite = CreateInvite::new(&db_pool)
        .execute()
        .await
        .map_err(|invite_error| format!("could not create an invite: {invite_error}"))?;
    println!("Invite code: {}", created_invite.invite_code.as_str());
    println!("Expires: {}", created_invite.expires_at_utc);
    println!("It works for one sign-up. This is the only time it's shown.");
    Ok(())
}

async fn list_messages(message_state: AppMessageState) -> Result<(), String> {
    let db_pool = connect().await?;
    let listed_messages = ListAppMessages::new(&db_pool)
        .execute(message_state)
        .await
        .map_err(|message_error| format!("could not list messages: {message_error}"))?;
    let state_name = match message_state {
        AppMessageState::Pending => "pending",
        AppMessageState::Failed => "failed",
    };
    if listed_messages.is_empty() {
        println!("No {state_name} app messages.");
        return Ok(());
    }
    for listed_message in &listed_messages {
        let kind_name = match listed_message.kind {
            AppMessageKind::Logout => "logout",
            AppMessageKind::Erase => "erase",
        };
        let last_status = listed_message
            .last_response_status
            .map_or_else(|| String::from("none"), |status| status.to_string());
        println!(
            "{} {} {kind_name} attempts={} last_status={last_status} created={} UTC next={} UTC",
            listed_message.id,
            listed_message.client_id,
            listed_message.attempts,
            listed_message.created_at_utc,
            listed_message.next_attempt_at_utc,
        );
    }
    println!("{} {state_name} app messages.", listed_messages.len());
    Ok(())
}

fn parse_client_settings(client_flags: &[&str]) -> Result<ClientSettings, String> {
    let mut single_values: HashMap<&str, String> = HashMap::new();
    let mut repeated_values: HashMap<&str, Vec<String>> = HashMap::new();
    let mut flag_words = client_flags.iter();
    while let Some(flag_name) = flag_words.next() {
        let flag_value = flag_words
            .next()
            .ok_or_else(|| format!("{flag_name} needs a value"))?;
        if SINGLE_VALUE_FLAGS.contains(flag_name) {
            if single_values
                .insert(flag_name, (*flag_value).to_owned())
                .is_some()
            {
                return Err(format!("{flag_name} can only be given once"));
            }
        } else if REPEATABLE_FLAGS.contains(flag_name) {
            repeated_values
                .entry(flag_name)
                .or_default()
                .push((*flag_value).to_owned());
        } else {
            return Err(format!("unknown flag {flag_name}\n\n{USAGE}"));
        }
    }
    let mut take_single = |flag_name: &str| {
        single_values
            .remove(flag_name)
            .ok_or_else(|| format!("{flag_name} is required"))
    };
    let display_name = take_single("--name")?;
    let logo = take_single("--logo")?;
    let colors_text = take_single("--colors")?;
    let backchannel_uri = take_single("--backchannel-uri")?;
    let mut take_repeated = |flag_name: &str| repeated_values.remove(flag_name).unwrap_or_default();
    Ok(ClientSettings {
        display_name,
        brand_colors: parse_brand_colors(&colors_text)?,
        logo,
        redirect_uris: take_repeated("--redirect-uri"),
        redirect_uri_patterns: take_repeated("--redirect-uri-pattern"),
        post_sign_out_uris: take_repeated("--post-sign-out-uri"),
        backchannel_uri,
    })
}

fn parse_brand_colors(colors_text: &str) -> Result<BrandColors, String> {
    let color_values: Vec<String> = colors_text
        .split(',')
        .map(|color_value| color_value.trim().to_owned())
        .collect();
    let [
        brand_light,
        brand_ink_light,
        brand_text_light,
        brand_dark,
        brand_ink_dark,
        brand_text_dark,
    ] = <[String; 6]>::try_from(color_values)
        .map_err(|_| String::from("--colors needs six comma-separated colors"))?;
    Ok(BrandColors {
        brand_light,
        brand_ink_light,
        brand_text_light,
        brand_dark,
        brand_ink_dark,
        brand_text_dark,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAIBX_FLAGS: [&str; 12] = [
        "--name",
        "DaiBX",
        "--logo",
        "daibx.svg",
        "--colors",
        "#2456f0,#ffffff,#2456f0,#6b92ff,#050b1f,#7d9fff",
        "--redirect-uri",
        "https://dai-bx.vercel.app/backend/auth/callback",
        "--redirect-uri",
        "http://localhost:3000/backend/auth/callback",
        "--backchannel-uri",
        "https://dai-bx.vercel.app/backend/auth/backchannel",
    ];

    #[test]
    fn reads_single_and_repeated_flags() {
        let client_settings = parse_client_settings(&DAIBX_FLAGS).expect("flags should parse");

        assert_eq!(client_settings.display_name, "DaiBX");
        assert_eq!(client_settings.redirect_uris.len(), 2);
        assert!(client_settings.redirect_uri_patterns.is_empty());
        assert_eq!(client_settings.brand_colors.brand_ink_dark, "#050b1f");
    }

    #[test]
    fn refuses_missing_duplicate_and_unknown_flags() {
        assert!(parse_client_settings(&DAIBX_FLAGS[2..]).is_err());
        assert!(
            parse_client_settings(&[DAIBX_FLAGS.as_slice(), &["--name", "Again"]].concat())
                .is_err()
        );
        assert!(
            parse_client_settings(&[DAIBX_FLAGS.as_slice(), &["--accent", "#000000"]].concat())
                .is_err()
        );
        assert!(parse_client_settings(&[DAIBX_FLAGS.as_slice(), &["--logo"]].concat()).is_err());
    }

    #[test]
    fn needs_exactly_six_colors() {
        assert!(parse_brand_colors("#2456f0,#ffffff").is_err());
        assert!(parse_brand_colors("#2456f0,#ffffff,#2456f0,#6b92ff,#050b1f,#7d9fff").is_ok());
    }
}
