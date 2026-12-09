use crate::features::account::entities::account_profile::ACCOUNT_DELETION_CONFIRMATION;
use crate::features::account::error::AccountError;
use crate::features::auth::form_input::{FormFailure, capitalise, describe_wait};
use crate::features::password_policy::error::{PasswordPolicyError, rejection_message};

pub fn account_form_failure(account_error: AccountError) -> Result<FormFailure, AccountError> {
    let failure_message = match account_error {
        AccountError::WrongPassword | AccountError::WrongCurrentPassword => {
            String::from("That password isn't right. Check it and try again.")
        }
        AccountError::WrongCode => String::from(
            "That code didn't work. Use a fresh one from your authenticator app, or a recovery code.",
        ),
        AccountError::SameEmail => String::from("That's already your email address."),
        AccountError::EmailTaken => String::from(
            "That address now belongs to another account, so your email stays as it was.",
        ),
        AccountError::InvalidLink => String::from(
            "This link doesn't work any more. It may be used or expired, so ask for a new one.",
        ),
        AccountError::StepExpired => {
            String::from("That step expired. Start replacing your authenticator again.")
        }
        AccountError::WrongConfirmation => {
            format!("Type {ACCOUNT_DELETION_CONFIRMATION} to confirm.")
        }
        AccountError::CurrentSession => {
            String::from("To end this browser's session, use Sign out at the top of the page.")
        }
        AccountError::SessionAlreadyEnded => String::from("That device was already signed out."),
        AccountError::Invalid(invalid_message) => capitalise(&invalid_message),
        AccountError::PasswordPolicy(PasswordPolicyError::Rejected(password_rejection)) => {
            capitalise(&rejection_message(password_rejection))
        }
        AccountError::Throttled {
            retry_after_seconds,
        } => {
            return Ok(FormFailure::Throttled(format!(
                "Too many attempts. Wait {} and try again.",
                describe_wait(retry_after_seconds)
            )));
        }
        other_error => return Err(other_error),
    };
    Ok(FormFailure::Message(failure_message))
}
