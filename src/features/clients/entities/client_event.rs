use crate::features::security_log::entities::security_event::{
    NewSecurityEvent, SecurityEventDetails, SecurityEventType,
};

pub fn client_event(event_type: SecurityEventType, client_id: &str) -> NewSecurityEvent {
    NewSecurityEvent {
        event_type,
        subject_ref: None,
        client_ip: None,
        user_agent: None,
        details: SecurityEventDetails::default()
            .with_text("client_id", client_id)
            .expect("a client id is a harmless detail"),
    }
}
