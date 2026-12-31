# GDPR notes

What personal data Accounts holds, why, where, for how long, and how it's deleted, including how deletion reaches the apps that use it. People read the same facts on `/privacy`. The kinds of data, companies and cookies there come from `src/features/legal/entities/privacy_notice.rs`, and a test fails when that list and the tables below differ.

## Who holds the data

Accounts and every app that signs people in through it (DaiBX, and later Study Aid and Savings Tracker) are run by one owner, Shan Padayhag. They are **one controller**: the same person decides why and how all of them process personal data, so passing a person's identity from Accounts to an app is not a disclosure to a third party, and no consent screen is shown between them. The owner is also the data protection officer, and never reads anyone's data except at that person's request.

This holds only while every client of Accounts belongs to the same owner. Before any app run by someone else becomes a client, Accounts needs a consent screen, a data processing or sharing agreement, and per-app (pairwise) `sub` values instead of one id shared by every app.

The services below process data on the owner's behalf under their standard data processing terms.

| Service | What it does | Where |
| --- | --- | --- |
| Supabase (Postgres) | stores everything listed below, in the `accounts` schema of the same project DaiBX uses | Singapore (ap-southeast-1) |
| AWS Lambda | runs the Accounts API and its minute scheduler; keeps their logs in CloudWatch | Singapore (ap-southeast-1) |
| Vercel | gives Accounts its public address and forwards every request to the Lambda | its global edge network; requests pass through and Vercel keeps its own short-lived request logs |
| Google (Gmail SMTP) | sends every Accounts email: verification, reset and email-change links, and sign-in alerts | Google's infrastructure |
| Have I Been Pwned | checks new passwords against known breaches | receives only the first 5 characters of the password's SHA-1, padded |
| Cloudflare R2 | stores the nightly backup, encrypted before it arrives, in a private bucket shared with DaiBX's backup | Asia-Pacific |
| GitHub Actions | makes each backup on a machine that is thrown away afterwards, and keeps no copy | wherever GitHub runs it |

## What's stored, and why

| Data | Purpose | Lawful basis |
| --- | --- | --- |
| Name and email | identifying the account, signing in, sending account links, and the copies each app keeps | contract |
| Password | stored only as an Argon2id hash | contract |
| Authenticator secret | checking sign-in codes; encrypted with AES-256-GCM, tied to the account id | contract |
| Recovery codes | signing in without the phone; stored only as Argon2id hashes, shown once | contract |
| Terms version and when it was shown | recording what the person was shown at sign-up | accountability |
| Which app the person signed up from (`users.signed_up_via_client_id`) | showing that app's branding through sign-up, and knowing where an account came from | legitimate interest |
| Accounts sessions: IP address, browser user agent, created and last-seen times | keeping the person signed in to Accounts, and the devices list on the account page | contract; legitimate interest in account security |
| App grants (`client_grants`): which app, first and last use | the record of which apps hold this person's data, so sign-out and deletion reach every one of them; the apps list on the account page | contract; accountability |
| Sign-in requests and one-time codes: the app, its return address, `state`, `nonce`, a PKCE challenge, and a hash of the code | finishing a sign-in into an app; they last 10 minutes and 60 seconds | contract |
| App messages (`app_messages`): which app, the account id, the Accounts session id for a single sign-out, the kind (`logout` or `erase`), delivery attempts and the app's last answer | telling apps that a person signed out or deleted their account | contract; legal obligation for erasure |
| Remembered devices: browser user agent and dates | skipping the code step on a trusted browser for 30 days | contract |
| Known browsers: a hash of the `__Host-accounts_browser` cookie's token, and when it was first and last seen | telling a new browser from one the person has used before | legitimate interest in account security |
| Pending sign-in alerts: the time, browser user agent and sign-in method of a new-browser sign-in | emailing the person about it | legitimate interest in account security |
| Email links: a hash of the token, and the new address for an email change | verifying an address, resetting a password, confirming an email change | contract |
| Throttle counters, keyed by the SHA-256 of an email address, by account id, by IP address, by app, or one overall email counter | slowing down guessing, and capping Accounts' emails at 100 a day | legitimate interest in security |
| Invites: a hash of the code, and which account used it | invite-only sign-up | legitimate interest |
| Security log: event type, time, IP address, user agent, the app involved, a few non-personal details | detecting and investigating account attacks | legitimate interest in security |
| Nightly backup: the `accounts` schema and DaiBX's data in one encrypted file, without the rows of sessions, session tokens, sign-in requests, one-time codes, code steps, email links, remembered devices, throttle counters and pending alerts | bringing accounts back if the database is lost | legitimate interest in keeping accounts safe |
| Technical logs: requests and faults at Vercel and in CloudWatch, and one `account deleted` line for each deletion, holding only the account's `security_ref` | finding faults, and erasing a deleted person again after a restore | legitimate interest; legal obligation for erasure |

### What each app receives

When a person signs in to an app, Accounts gives that app's back-end one ID token holding the account id (`sub`), name, email, whether the email is verified, the Accounts session id (`sid`) and when the person signed in. Nothing else leaves Accounts: no password, code, authenticator secret, IP address or device list. The `sub` is the same in every app, which is fine while one controller runs them all (see above). Each app keeps its own copy of the name and email, refreshed at each sign-in, and is responsible for its own data in its own GDPR notes.

## Cookies

Every cookie is strictly necessary for signing in or keeping an account safe, so none needs consent. All are `__Host-`, `Secure`, `HttpOnly` and `SameSite=Lax`, and they belong only to Accounts' own address: no app ever receives them.

| Cookie | What it does | Lasts |
| --- | --- | --- |
| `__Host-accounts_access` | proves the Accounts session on each request | 15 minutes |
| `__Host-accounts_refresh` | renews the access cookie | the session's life |
| `__Host-accounts_challenge` | carries a sign-in between the password and code steps | 5 minutes |
| `__Host-accounts_device` | a browser the person chose to remember, skipping the code step | 30 days |
| `__Host-accounts_browser` | a browser that has signed in before, so a sign-in from it sends no alert | 1 year |

The pages run no script and keep nothing in browser storage.

The security log never holds passwords, tokens, codes, secrets or email addresses. Each row points to the account through `users.security_ref`, a random reference used nowhere else.

## How long it's kept

| Data | Kept until |
| --- | --- |
| Account, password hash, authenticator secret, recovery codes, app grants | the person deletes the account |
| Accounts sessions | ended (sign-out, 7 days idle, or 30 days after sign-in), then deleted by the daily purge |
| Session tokens, code steps, sign-in requests, one-time codes, email links, remembered devices, throttle counters, unused invites | they expire (between 60 seconds and 30 days), then deleted by the daily purge |
| Known browsers | 1 year after the browser was last seen, then deleted by the daily purge |
| App messages | 30 days after delivery, then deleted by the daily purge. A message that failed for 7 days stays until the operator has dealt with it (see "Erasure") |
| Pending sign-in alerts | sent, then deleted; one that still can't be sent after an hour is deleted and recorded in the security log |
| Security log | 12 months, then deleted by the daily purge |
| Nightly backup | 14 days, then deleted by the bucket's own rule within a day, so a deleted person is gone from every backup within 15 days |
| Lambda and scheduler logs in CloudWatch | 90 days in production, 30 in development |

The purge is `accounts.purge_expired_auth_data()`, run daily at 03:23 UTC by Supabase's `pg_cron` in each environment (`ops/schedule-purge.sql`, run once per environment as the database owner; scheduled on dev and prod on 2026-12-09).

## Erasure

Deleting the account on the account page (the password, a code and the words "delete my account") erases the person from Accounts and from every app they used, in two steps.

1. **In Accounts, at once, in one transaction:** one `erase` message is written for every app in the person's `client_grants`, then the account row and everything it owns is deleted: sessions, tokens, devices, known browsers, pending alerts, recovery codes, email links, code steps, sign-in requests, codes and grants. The security log keeps its rows, with an `account_deleted` row added; with the account gone, its `security_ref` matches nothing. An invite the person used stays, but no longer points to them.
2. **In each app, through the outbox:** each `erase` message is delivered straight away as a signed token to the app's back-channel address, and the app deletes the person and everything they own (DaiBX deletes its `users` row, which cascades to all their data). An app that doesn't answer is retried at 1, 2, 4… minutes, up to an hour apart, for 7 days.

`client_grants` is what makes step 2 complete: every app that ever received a person's identity has a grant row, written in the same transaction that issues the ID token, so no app is left out.

The `erase` message is the only thing that still names the deleted account (by its id, never by name or email) until it is delivered and then purged 30 days later. If one fails for 7 days, `cargo run --bin operator -- messages failed` lists it. The operator then fixes the app and deletes the person's data there by hand, which meets "without undue delay" for an outage longer than a week. The operator checks that list after every deploy and once a week.

There's no grace period and no undo. CloudWatch logs age out on their own schedule.

**Backups.** The nightly backup is made by DaiBX's api repository (`.github/workflows/backup.yml`), because both schemas share one database. A deleted person stays in the backups made before the deletion until the last of them is deleted, within 15 days. Each deletion writes one CloudWatch line, `account deleted`, with only the `security_ref`. After a restore, the operator deletes again everyone those lines name (`ops/restore-backup.md` in that repository), so a backup never brings a deleted person back.

## A copy of someone's data

Anyone can ask by email for a copy of what Accounts keeps about them, and gets it within 30 days.

1. Check that the request came from the address on the account. If it didn't, answer to that address and ask.
2. As the database owner, run `psql "$DATABASE_URL" --no-psqlrc -At -v account_email='<address>' -f ops/export-person.sql > <file>.json`. It only reads.
3. Send the file only to the address on the account, then delete it from the computer and from the sent mail.

The file leaves out the password hash, the authenticator secret, the recovery code hashes, and the hashes and secrets behind sessions, links and codes: they are keys, not facts about the person, and would let someone in. Counters kept by IP address alone are left out too, because nothing says whose they are. Each app has its own export for its own data.

## The move from DaiBX

DaiBX's accounts, recovery codes, known browsers and account security log moved into Accounts with the same ids (`ops/move-daibx-accounts.sql`). That move changes where the data lives, not who controls it or why it is held, so no one needs to be asked again. Remembered devices weren't moved, so people tick "remember this device" again. After the move, DaiBX keeps only the name and email it needs to show, and drops its password hashes, authenticator secrets and recovery codes (T21).

## Not yet offered

- **Exporting account data** with a button. People ask by email (see above).
- **Notifications after other security changes**, such as an email when the password changes. Only a sign-in from a new browser sends an email today.
