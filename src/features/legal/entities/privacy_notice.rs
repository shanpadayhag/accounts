pub struct StoredItem {
    pub what: &'static str,
    pub why: &'static str,
    pub kept_for: &'static str,
    pub recorded_as: &'static [&'static str],
}

pub struct ServiceProvider {
    pub name: &'static str,
    pub role: &'static str,
    pub recorded_as: &'static str,
}

pub struct NoticeCookie {
    pub name: &'static str,
    pub purpose: &'static str,
    pub lasts: &'static str,
}

pub const STORED_ITEMS: &[StoredItem] = &[
    StoredItem {
        what: "Your name and email",
        why: "To know whose account it is, to sign you in, and to email you links and warnings",
        kept_for: "Until you delete your account",
        recorded_as: &["Name and email"],
    },
    StoredItem {
        what: "Your password, authenticator secret and recovery codes. The password and codes are scrambled so nobody can read them back, and the secret is encrypted",
        why: "To check that it’s you",
        kept_for: "Until you change them or delete your account",
        recorded_as: &["Password", "Authenticator secret", "Recovery codes"],
    },
    StoredItem {
        what: "Which version of the terms you agreed to, and when",
        why: "To have a record of what you were shown",
        kept_for: "Until you delete your account",
        recorded_as: &["Terms version and when it was shown"],
    },
    StoredItem {
        what: "The app you signed up from, and the apps you use, with the first and last time",
        why: "To show you your apps, and to reach every one of them when you sign out or delete your account",
        kept_for: "Until you delete your account",
        recorded_as: &["Which app the person signed up from", "App grants"],
    },
    StoredItem {
        what: "Where you’re signed in: the IP address and browser, and when it started and was last used",
        why: "To keep you signed in, and to show you your devices",
        kept_for: "Until you sign out, leave it unused for 7 days, or 30 days pass. Then it is deleted within a day",
        recorded_as: &["Accounts sessions"],
    },
    StoredItem {
        what: "Browsers you asked us to remember, and browsers you have used before",
        why: "To skip the code on a browser you trust, and to warn you about one you haven’t used",
        kept_for: "30 days for a remembered browser, and 1 year after its last use for a known one. Then it is deleted within a day",
        recorded_as: &["Remembered devices", "Known browsers"],
    },
    StoredItem {
        what: "A warning waiting to be emailed: the time, the browser and how it signed in",
        why: "To tell you about a sign-in from a new browser",
        kept_for: "Until it is sent, or about an hour if it can’t be",
        recorded_as: &["Pending sign-in alerts"],
    },
    StoredItem {
        what: "Sign-ins that aren’t finished, and links we emailed you, with the new address if you’re changing your email",
        why: "To finish what you started, and to make sure it was you",
        kept_for: "Until they run out, which is between a minute and a day. Then they are deleted within a day",
        recorded_as: &["Sign-in requests and one-time codes", "Email links"],
    },
    StoredItem {
        what: "Messages to your apps saying that you signed out or deleted your account. They carry your account number, not your name or email",
        why: "To sign you out everywhere, and to have every app erase you",
        kept_for: "30 days after the app gets it",
        recorded_as: &["App messages"],
    },
    StoredItem {
        what: "Counts of attempts, by IP address, account number or a scrambled copy of the email address",
        why: "To slow down anyone guessing passwords or codes",
        kept_for: "About a day after the count ends",
        recorded_as: &[
            "Throttle counters, keyed by the SHA-256 of an email address, by account id, by IP address, by app, or one overall email counter",
        ],
    },
    StoredItem {
        what: "The invite you used",
        why: "To let in only people who were invited",
        kept_for: "The invite stays. When you delete your account it no longer points to you",
        recorded_as: &["Invites"],
    },
    StoredItem {
        what: "A security log: sign-ins, refused sign-ins and changes to your account, with the time, IP address, browser and app. It carries a random number instead of your name, email or account number",
        why: "To notice and look into attacks",
        kept_for: "12 months, even if you delete your account. By then nothing links the number to you",
        recorded_as: &["Security log"],
    },
    StoredItem {
        what: "A backup of Accounts and DaiBX every night, encrypted before it is stored. Your sessions, remembered browsers, unfinished sign-ins, links, waiting warnings and counts aren’t in it",
        why: "To bring your account back if the database is ever lost",
        kept_for: "14 days, then deleted within a day, even if you delete your account",
        recorded_as: &["Nightly backup"],
    },
    StoredItem {
        what: "Technical logs of requests, kept by the companies that run Accounts for us. When you delete your account they get one line with the random number from the security log",
        why: "To find and fix faults, and to delete you again if a backup is ever put back",
        kept_for: "Up to 90 days",
        recorded_as: &["Technical logs"],
    },
];

pub const SERVICE_PROVIDERS: &[ServiceProvider] = &[
    ServiceProvider {
        name: "Supabase",
        role: "keeps the database, in Singapore",
        recorded_as: "Supabase",
    },
    ServiceProvider {
        name: "Amazon Web Services",
        role: "runs the server and keeps its logs, in Singapore",
        recorded_as: "AWS Lambda",
    },
    ServiceProvider {
        name: "Vercel",
        role: "passes on your requests from the location nearest you, and keeps short logs of them",
        recorded_as: "Vercel",
    },
    ServiceProvider {
        name: "Google",
        role: "sends our emails to you, through Gmail",
        recorded_as: "Google",
    },
    ServiceProvider {
        name: "Have I Been Pwned",
        role: "tells us if a new password has leaked before. It gets a small piece of a scrambled copy, never the password or who you are",
        recorded_as: "Have I Been Pwned",
    },
    ServiceProvider {
        name: "Cloudflare",
        role: "keeps the encrypted backups, in the Asia-Pacific region, and has no key to open them",
        recorded_as: "Cloudflare R2",
    },
    ServiceProvider {
        name: "GitHub",
        role: "makes the nightly backup on a machine that is thrown away afterwards, and keeps no copy",
        recorded_as: "GitHub Actions",
    },
];

pub const NOTICE_COOKIES: &[NoticeCookie] = &[
    NoticeCookie {
        name: "__Host-accounts_access",
        purpose: "proves you’re signed in",
        lasts: "15 minutes",
    },
    NoticeCookie {
        name: "__Host-accounts_refresh",
        purpose: "renews that proof while you’re signed in",
        lasts: "up to 30 days",
    },
    NoticeCookie {
        name: "__Host-accounts_challenge",
        purpose: "carries you from the password step to the code step",
        lasts: "5 minutes",
    },
    NoticeCookie {
        name: "__Host-accounts_device",
        purpose: "skips the code on a browser you asked us to remember",
        lasts: "30 days",
    },
    NoticeCookie {
        name: "__Host-accounts_browser",
        purpose: "recognises a browser you have used before, so you aren’t warned about it",
        lasts: "1 year",
    },
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    const GDPR_NOTES: &str = include_str!("../../../../docs/security/gdpr-notes.md");

    fn recorded_names(table_heading: &str) -> BTreeSet<&'static str> {
        let table_start = GDPR_NOTES
            .find(table_heading)
            .expect("the notes should have the table");
        GDPR_NOTES[table_start..]
            .lines()
            .skip(2)
            .take_while(|table_row| table_row.starts_with('|'))
            .map(|table_row| {
                let first_cell = table_row
                    .split('|')
                    .nth(1)
                    .expect("a row should have a first cell");
                first_cell
                    .split([':', '('])
                    .next()
                    .unwrap_or(first_cell)
                    .trim()
                    .trim_matches('`')
            })
            .collect()
    }

    #[test]
    fn the_page_names_every_kind_of_data_in_the_notes_and_no_other() {
        let named_on_the_page: BTreeSet<&str> = STORED_ITEMS
            .iter()
            .flat_map(|stored_item| stored_item.recorded_as.iter().copied())
            .collect();

        assert_eq!(
            named_on_the_page,
            recorded_names("| Data | Purpose | Lawful basis |")
        );
    }

    #[test]
    fn the_page_names_every_company_in_the_notes_and_no_other() {
        let named_on_the_page: BTreeSet<&str> = SERVICE_PROVIDERS
            .iter()
            .map(|service_provider| service_provider.recorded_as)
            .collect();

        assert_eq!(
            named_on_the_page,
            recorded_names("| Service | What it does | Where |")
        );
    }

    #[test]
    fn the_page_names_every_cookie_in_the_notes_and_no_other() {
        let named_on_the_page: BTreeSet<&str> = NOTICE_COOKIES
            .iter()
            .map(|notice_cookie| notice_cookie.name)
            .collect();

        assert_eq!(
            named_on_the_page,
            recorded_names("| Cookie | What it does | Lasts |")
        );
    }
}
