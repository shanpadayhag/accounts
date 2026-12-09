use crate::core::state::AppState;
use crate::features::app_messages::actions::deliver_app_messages::{
    DeliverAppMessages, DeliveryTally,
};
use crate::features::sign_in_alerts::actions::send_pending_sign_in_alerts::SendPendingSignInAlerts;
use crate::features::sign_in_alerts::entities::sign_in_alert::{
    SIGN_IN_ALERT_RUN_BUDGET, SignInAlertTally,
};

pub const APP_MESSAGE_BATCH_SIZE: i64 = 50;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MinuteJobTally {
    pub app_messages: DeliveryTally,
    pub sign_in_alerts: SignInAlertTally,
}

pub struct RunMinuteJobs<'a> {
    app_state: &'a AppState,
}

impl<'a> RunMinuteJobs<'a> {
    pub fn new(app_state: &'a AppState) -> Self {
        Self { app_state }
    }

    pub async fn execute(&self) -> MinuteJobTally {
        let app_messages = DeliverAppMessages::new(self.app_state)
            .deliver_due(APP_MESSAGE_BATCH_SIZE)
            .await
            .unwrap_or_else(|delivery_error| {
                tracing::error!(error = %delivery_error, "app messages could not be delivered");
                DeliveryTally::default()
            });
        let smtp_settings = &self.app_state.app_config.smtp_settings;
        let sign_in_alerts = SendPendingSignInAlerts::new(
            &self.app_state.db_pool,
            &self.app_state.mail_transport,
            &smtp_settings.mail_from,
            &self.app_state.app_config.app_origin,
        )
        .execute(SIGN_IN_ALERT_RUN_BUDGET)
        .await
        .unwrap_or_else(|alert_error| {
            tracing::error!(error = %alert_error, "sign-in alerts could not be sent");
            SignInAlertTally::default()
        });
        MinuteJobTally {
            app_messages,
            sign_in_alerts,
        }
    }
}
