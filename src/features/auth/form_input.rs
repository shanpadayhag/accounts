use crate::features::auth::error::AuthError;
use crate::features::password_policy::error::{PasswordPolicyError, rejection_message};

const MAX_NAME_CHARACTERS: usize = 100;
const MAX_EMAIL_CHARACTERS: usize = 254;

pub const INVALID_NAME_MESSAGE: &str = "Enter a name of 1 to 100 characters.";
pub const INVALID_EMAIL_MESSAGE: &str = "Enter a valid email address.";

pub fn check_name(entered_name: &str) -> Option<&str> {
    let trimmed_name = entered_name.trim();
    let name_character_count = trimmed_name.chars().count();
    (1..=MAX_NAME_CHARACTERS)
        .contains(&name_character_count)
        .then_some(trimmed_name)
}

pub fn check_email(entered_email: &str) -> Option<&str> {
    let trimmed_email = entered_email.trim();
    let is_valid_address = trimmed_email.len() <= MAX_EMAIL_CHARACTERS
        && trimmed_email.parse::<lettre::Address>().is_ok();
    is_valid_address.then_some(trimmed_email)
}

pub enum FormFailure {
    Message(String),
    Throttled(String),
}

pub fn form_failure(auth_error: AuthError) -> Result<FormFailure, AuthError> {
    match auth_error {
        AuthError::InvalidCredentials => Ok(FormFailure::Message(String::from(
            "That email and password don't match. Check them and try again.",
        ))),
        AuthError::InvalidInvite => Ok(FormFailure::Message(String::from(
            "That invite code doesn't work. It may be mistyped, used or expired.",
        ))),
        AuthError::InvalidLink => Ok(FormFailure::Message(String::from(
            "This link doesn't work any more. It may be used or expired, so ask for a new one.",
        ))),
        AuthError::WrongCode => Ok(FormFailure::Message(String::from(
            "That code didn't work. Check your authenticator app and try again.",
        ))),
        AuthError::PasswordPolicy(PasswordPolicyError::Rejected(password_rejection)) => Ok(
            FormFailure::Message(capitalise(&rejection_message(password_rejection))),
        ),
        AuthError::Throttled {
            retry_after_seconds,
        } => Ok(FormFailure::Throttled(format!(
            "Too many attempts. Wait {} and try again.",
            describe_wait(retry_after_seconds)
        ))),
        other_error => Err(other_error),
    }
}

pub(crate) fn describe_wait(retry_after_seconds: u64) -> String {
    let wait_minutes = retry_after_seconds.div_ceil(60).max(1);
    let wait_hours = retry_after_seconds.div_ceil(3600);
    match wait_minutes {
        1 => String::from("a minute"),
        2..=90 => format!("{wait_minutes} minutes"),
        _ => format!("{wait_hours} hours"),
    }
}

pub(crate) fn capitalise(message: &str) -> String {
    let mut message_characters = message.chars();
    match message_characters.next() {
        Some(first_character) => {
            let mut capitalised = first_character.to_uppercase().collect::<String>();
            capitalised.push_str(message_characters.as_str());
            if !capitalised.ends_with('.') {
                capitalised.push('.');
            }
            capitalised
        }
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_and_checks_names_and_emails() {
        assert_eq!(check_name("  Shan  "), Some("Shan"));
        assert_eq!(check_name("   "), None);
        assert_eq!(
            check_email(" person@example.com "),
            Some("person@example.com")
        );
        assert_eq!(check_email("not an email"), None);
    }

    #[test]
    fn describes_the_wait_in_whole_minutes() {
        assert_eq!(describe_wait(5), "a minute");
        assert_eq!(describe_wait(61), "2 minutes");
        assert_eq!(describe_wait(90 * 60), "90 minutes");
        assert_eq!(describe_wait(23 * 3600 + 1), "24 hours");
    }

    #[test]
    fn capitalises_policy_messages_as_sentences() {
        assert_eq!(
            capitalise("this password is too common"),
            "This password is too common."
        );
    }
}
