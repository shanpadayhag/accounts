use std::sync::Arc;
use std::time::Duration;

use accounts::core::config::app_config::AppConfig;
use accounts::core::database::database_connect_options;
use accounts::core::http_client::build_http_client;
use accounts::core::logging::init_logging;
use accounts::core::mail_transport::build_mail_transport;
use accounts::core::state::AppState;
use accounts::features::scheduled_jobs::actions::run_minute_jobs::RunMinuteJobs;
use lambda_http::lambda_runtime::{self, LambdaEvent, service_fn};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;

const DATABASE_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

async fn run_minute_jobs(app_state: &AppState) -> Result<Value, lambda_runtime::Error> {
    let minute_job_tally = RunMinuteJobs::new(app_state).execute().await;
    tracing::info!(
        messages_delivered_count = minute_job_tally.app_messages.delivered_count,
        messages_retrying_count = minute_job_tally.app_messages.retrying_count,
        messages_failed_count = minute_job_tally.app_messages.failed_count,
        alerts_sent_count = minute_job_tally.sign_in_alerts.sent_count,
        alerts_retry_count = minute_job_tally.sign_in_alerts.retry_count,
        alerts_dropped_count = minute_job_tally.sign_in_alerts.dropped_count,
        "app messages and sign-in alerts handled"
    );
    Ok(json!({
        "appMessagesDelivered": minute_job_tally.app_messages.delivered_count,
        "appMessagesFailed": minute_job_tally.app_messages.failed_count,
        "signInAlertsSent": minute_job_tally.sign_in_alerts.sent_count,
    }))
}

#[tokio::main]
async fn main() -> Result<(), lambda_runtime::Error> {
    init_logging();

    let app_config = AppConfig::from_environment().expect("configuration must be complete");
    let connect_options = database_connect_options(&app_config.database_url)
        .expect("DATABASE_URL must be a valid address");
    let db_pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(DATABASE_ACQUIRE_TIMEOUT)
        .connect_with(connect_options)
        .await
        .expect("the database must be reachable at startup");
    let mail_transport = build_mail_transport(&app_config.smtp_settings);
    let app_state = AppState {
        db_pool,
        app_config: Arc::new(app_config),
        http_client: build_http_client(),
        mail_transport,
    };
    let app_state = &app_state;
    lambda_runtime::run(service_fn(|_: LambdaEvent<Value>| {
        run_minute_jobs(app_state)
    }))
    .await
}
