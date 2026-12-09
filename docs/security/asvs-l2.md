# ASVS 5.0 Level 2 record

This maps OWASP ASVS 5.0 requirements to where Accounts meets them, or why they don't apply. It covers every Level 1 and Level 2 requirement in V6 Authentication, V7 Session Management, V9 Self-contained Tokens and V10 OAuth and OIDC, and the V3, V11, V13 and V16 requirements that Accounts' pages, keys, configuration and logs touch. Requirement numbers and levels come from the OWASP ASVS repository (`5.0/en`, commit `2b47a9d`, 15 October 2026). The summaries are paraphrased; read the standard for the exact wording.

Accounts is the sign-in service for DaiBX, Study Aid and Savings Tracker. It is an OpenID Provider and OAuth authorization server for first-party, confidential clients only. DaiBX's own record (`dai-bx/api/docs/security/asvs-l2.md`) covers the client side.

**Status key**
- **Met:** implemented, with a pointer to the code or the test that proves it.
- **Met, documented deviation (D*n*):** implemented differently from the letter of the requirement, for a reason written under "Deviations".
- **Not applicable:** Accounts has no such feature.

Paths are relative to the repository root. Tests named without a path are under `tests/features/`.

## Documentation the requirements ask for

### Anti-automation (6.1.1, 6.3.1)

Accounts never locks an account. It slows attackers down and answers `429` with a `Retry-After` header instead (`src/features/throttling/`).

- **Per account and IP address:** 5 failures are free, then each further failure blocks that pair for 60 seconds, doubling up to 15 minutes. A success clears the count.
- **Per account:** at most 100 failures an hour from all addresses together. A browser holding a valid remembered-device cookie for that account skips this limit, so an attacker spraying an account from many addresses can't lock its owner out of their own devices.
- **Per IP address:** at most 100 failures an hour across all accounts.
- **What counts:** wrong passwords at sign-in and on account pages share one counter; wrong authenticator or recovery codes share another; wrong client secrets at `POST /oauth/token` have their own, keyed by client id and IP address.
- **One-time steps:** a code step (`auth_challenges`) allows 5 tries in 5 minutes, then it's deleted.
- **Email requests per address:** 3 an hour for each purpose (verification, password reset, email change).
- **Email requests per IP address:** sign-up, password reset and verification resend share 10 an hour.
- **All account emails:** at most 100 sent in 24 hours, under Gmail's limit of 500 a day for a personal account. The cap is read before any account lookup, so a full cap refuses known and unknown addresses alike, and only an email really sent counts.
- **Throttle keys use the SHA-256 of the lowercased email**, so throttling behaves the same for real and unknown addresses.
- **Client IP:** read from `x-vercel-forwarded-for`, which Vercel overwrites (`src/core/middlewares/client_ip.rs`). D6 covers a caller who skips Vercel.

### Context-specific words (6.1.2, 6.2.11)

A new password is refused if it contains, ignoring case:
- `accounts`, `daibx`, `studyaid` or `savings`, the service and app names;
- any word of 3 or more letters or digits from the person's name;
- any word of 3 or more letters or digits from their email address, before and after the `@`.

The list is built per person in `src/features/password_policy/entities/new_password.rs` and checked at sign-up, password change and password reset.

### Sign-in paths (6.1.3, 6.3.4)

Every way in needs the password plus a second factor:

| Path | Proof | Where |
| --- | --- | --- |
| Password and authenticator code | password, then a 6-digit TOTP code within the 5-minute challenge | `POST /sign-in`, `POST /sign-in/code` |
| Password and recovery code | password, then one unused recovery code | `POST /sign-in`, `POST /sign-in/recovery-code` |
| Password on a remembered device | password, plus a 30-day device cookie created only after a successful code on that browser | `POST /sign-in` |
| Password reset | the emailed link (30 minutes, single use), then a code as above; the reset itself never signs anyone in | `POST /reset-password` |
| First setup | the emailed verification link, then a code from the newly scanned authenticator | `/verify-email`, `/sign-in/authenticator` |
| An app asking again | a live Accounts session in this browser, itself created by one of the paths above | `GET /oauth/authorize` (`a_live_accounts_session_goes_straight_back_with_a_code`) |

Changes to an account's own security need fresh proof while signed in: the email address, recovery codes, authenticator, password and deletion need the password and a code; ending another device or signing out everywhere needs the password. Signing out of one app needs nothing more than the session, because it can only take access away. There are no other paths: no social sign-in, magic links, SMS or API keys.

### Session lifetimes and concurrency (7.1.1, 7.1.2)

- **Tokens:** an access token lives 15 minutes. The refresh token renews it, rotates on every use, and is good for 7 days. A replaced refresh token is accepted once more within 30 seconds (two tabs renewing at once); after that, any use counts as theft and ends the session (`auth/session.rs`).
- **Inactivity:** a session unused for 7 days ends.
- **Absolute limit:** every session ends 30 days after sign-in.
- **Deviation from NIST SP 800-63B (D3):** its AAL2 guidance asks for re-authentication within hours. Accounts deviates on purpose: the apps hold one person's own tasks, study cards and savings, every session is server-side and revocable, every security change asks for the password and a code again, and the person can see and end sessions at any time.
- **Concurrent sessions:** unlimited. Each sign-in is its own session; the account page lists them with their device and last activity, and any one, or all, can be ended there after re-entering the password.

### Single sign-on between Accounts and the apps (7.1.3, 7.6.1)

- **Two layers of session.** Accounts keeps its own session (cookies `__Host-accounts_access` and `__Host-accounts_refresh`). Each app keeps its own, created from a verified ID token. Neither cookie is ever sent to the other host. The ID token's `sid` claim is the Accounts session id, and each app stores it with its own session.
- **Signing in to a second app** while the Accounts session is live needs no prompt: Accounts answers the authorization request with a code straight away (`a_second_app_in_the_same_browser_signs_in_without_any_prompt`). Each app sets its own session length; DaiBX's is the same 7-day idle and 30-day absolute limit.
- **Signing out of an app** sends the browser to `GET /oauth/end-session`, which ends the Accounts session named in `id_token_hint` if it is this browser's, and queues a back-channel logout for every other app that session was used with (`ends_the_browsers_session_named_in_the_hint_and_tells_only_the_other_apps`).
- **Signing out everywhere, changing the password, replacing the authenticator or resetting the password** ends the Accounts sessions and queues a logout for every app the person used (`signing_out_everywhere_ends_every_session_and_tells_every_app`, `a_reset_tells_every_app_the_person_used_to_sign_them_out`).
- **Signing out of one app** from the account page tells only that app (`signing_out_of_one_app_tells_only_that_app`).
- **Delivery:** messages are written in the same transaction as the change that causes them, delivered once inline, then retried by the minute scheduler at 1, 2, 4… minutes up to an hour apart, for 7 days, then marked failed for the operator (`app_messages/delivery.rs`). An app that misses every message still ends its sessions at its own limits, and can't start a new one, because Accounts no longer has a session to answer with.

### Clients and tokens (10.4, 10.5, 10.7)

- **Clients:** first-party and confidential only, registered with the operator CLI (`cargo run --bin operator -- client …`), never at runtime. Each has an exact list of redirect URIs and post-sign-out URIs, a back-channel URI, and a 256-bit secret stored as SHA-256 and printed once. A rotated secret keeps working for 24 hours.
- **Flow:** authorization code with PKCE `S256` only, `response_type=code` only, `scope` must contain `openid`, `state` and `nonce` required. Every authorization response carries `iss`.
- **Codes:** 60 seconds, single use, bound to the client, redirect URI, PKCE challenge and nonce. A second use of a code ends the Accounts session behind it and tells every app.
- **ID tokens:** ES256 only, `kid` required, 5-minute life, claims `iss`, `sub`, `aud`, `azp`, `exp`, `iat`, `auth_time`, `nonce`, `sid`, `name`, `email`, `email_verified`. No access or refresh tokens are issued. The token endpoint answers `Cache-Control: no-store`.
- **Consent:** none is asked. Every client belongs to the same controller as Accounts, and the apps are listed in the privacy notice. The account page lists every app the person has used, with first and last use, and can sign them out of any one.

### Key management and cryptography inventory (11.1.1, 11.1.2)

| Use | Algorithm | Key or secret | Where it lives | Replaced |
| --- | --- | --- | --- | --- |
| Passwords | Argon2id, 19 MiB, 2 passes, 1 lane | none | `src/core/security/password_hash.rs` | settings raised when guidance changes; old hashes re-hashed at next sign-in |
| Recovery codes | Argon2id, the same settings | none | `src/core/security/recovery_code.rs` | when the person makes new codes |
| Authenticator secrets | AES-256-GCM, bound to the account id | `TOTP_KEYS`, versioned, `TOTP_KEY_CURRENT` for new secrets | Lambda environment and the password manager | shared with DaiBX during the move (D5); Accounts gets its own key afterwards (follow-up 1) |
| Sign-in codes | HMAC-SHA-1 (TOTP, RFC 6238), 6 digits, 30 seconds | the per-account authenticator secret | encrypted in `users` | when the person replaces the authenticator |
| ID and logout tokens | ES256 (ECDSA P-256, SHA-256) | `ID_TOKEN_KEYS`, versioned P-256 private keys, `ID_TOKEN_KEY_CURRENT` signs | Lambda environment and the password manager | add a new version and make it current; keep the old one published until every token it signed has expired (5 minutes) |
| Client secrets | 32 random bytes; stored only as SHA-256, compared in constant time | one per client | the client's own secrets; Accounts holds only the hash | `client rotate-secret`; the old one works for 24 hours |
| Session, device, browser, link and code tokens | 32 random bytes from the operating system; stored only as SHA-256 | none | `src/core/security/opaque_token.rs` | on every use or at expiry |
| Breached-password check | SHA-1 prefix (k-anonymity) | none | `src/features/password_policy/` | not applicable |
| Database connection | TLS, `verify-full` against the Supabase root CA | the `accounts_app` password | Lambda environment | at once if it may have leaked |
| Email | TLS to Gmail SMTP | the Gmail app password | Lambda environment | at once if it may have leaked |

Rules: keys come only from a cryptographic random source, never from code or the repository; each key has one purpose; a secret is never logged or printed, except a new client secret, which the CLI prints once to the operator; the owner is the only person with access, and every key is in the password manager.

### Services Accounts talks to (13.1.1, 13.2.4, 13.2.5)

| From | To | Why | How |
| --- | --- | --- | --- |
| Browser | `sp-account.vercel.app` (prod), `sp-account-dev.vercel.app` (dev) | pages and forms | HTTPS only (HSTS) |
| Vercel (`vercel.json` rewrite) | the API Lambda's Function URL | forwarding every path | HTTPS |
| App back-ends (DaiBX API) | `/oauth/token` and `/oauth/jwks` on the same address | swapping codes, fetching keys | HTTPS, HTTP Basic client secret |
| API and scheduler Lambdas | each client's registered `backchannel_uri` | logout and erase messages | HTTPS, signed logout token, 2-second timeout inline |
| API and scheduler Lambdas | Supabase session pooler, `ap-southeast-1` | the database | TLS `verify-full` |
| API and scheduler Lambdas | `smtp.gmail.com` | sending email | TLS, app password |
| API Lambda | `api.pwnedpasswords.com` | the breached-password check | HTTPS, 2-second timeout |
| EventBridge | the scheduler Lambda | the minute run | AWS-internal invoke |
| GitHub Actions | Supabase, AWS Lambda | migrations, deploys | TLS; short-lived AWS role for deploys |

That table is the allowlist. Outbound hosts come only from configuration (`DATABASE_URL`, `SMTP_HOST`, `HIBP_API_BASE_URL`) or from a client's back-channel URI, which only the operator CLI can write. No request can name a host or URL for the server to fetch, and the HTTP client follows no redirects (`src/core/http_client.rs`).

### Log inventory (16.1.1, 16.2.3)

| Log | Written by | Holds | Kept | Goes to |
| --- | --- | --- | --- | --- |
| API logs | `accounts-api-*` through `tracing`, as JSON | refused requests (route, status), internal errors, skipped breached-password checks; never bodies, cookies, tokens, codes or secrets | 90 days prod, 30 dev | CloudWatch Logs, `ap-southeast-1` |
| Scheduler logs | `accounts-scheduler-*` | each run's counts, message deliveries and failures, alert send failures, the email cap being reached | 90 days prod, 30 dev | CloudWatch Logs, `ap-southeast-1` |
| Security log | the API, table `accounts.security_events` | account security events with time, IP, user agent, the app involved and a pseudonymous `security_ref` | 12 months | Supabase |
| App message log | table `accounts.app_messages` | which app was told what about which account, and the answer | 30 days after delivery | Supabase |
| Vercel request logs | Vercel | request lines | Vercel's own retention | Vercel |
| CI logs | GitHub Actions | build, test and deploy steps; secrets masked | GitHub's retention | GitHub |

## Deviations

- **D1 Secrets in encrypted Lambda settings (13.3.1).** As in DaiBX: secrets live in encrypted Lambda environment settings and GitHub secrets, outside the code and build output, rather than in a separate vault. Revisit when anyone else gets AWS access.
- **D2 SHA-1 (11.4.1, 11.4.3).** As in DaiBX: HMAC-SHA-1 is the authenticator-app standard for six-digit codes, and the breached-password service looks passwords up by a SHA-1 prefix. Neither use relies on collision resistance.
- **D3 Session lifetimes (7.1.1).** 7 days idle and 30 days absolute, longer than NIST's AAL2 guidance; reasons under "Session lifetimes and concurrency".
- **D4 Dev redirect patterns (10.4.1).** On dev only, a client may also list redirect patterns, so Vercel preview deployments of an app can sign in. A pattern matches only the app's own preview addresses (`a_dev_pattern_matches_only_its_own_apps_preview_addresses_and_prod_ignores_it`). Prod never matches a pattern, and the prod Lambda refuses to start while any client holds one (`src/features/clients/actions/refuse_patterns_in_prod.rs`).
- **D5 Shared `TOTP_KEYS` during the move (11.1.1).** Authenticator secrets moved from DaiBX still open only with DaiBX's key, so Accounts holds the same `TOTP_KEYS` as DaiBX until follow-up 1 re-encrypts them under a key of Accounts' own. Until then, a leak of either service's environment exposes the key for both.
- **D6 Direct Function URL calls (6.3.1).** Vercel's `vercel.json` rewrite can't add a request header, so unlike DaiBX the Lambda can't demand an origin secret, and a caller who finds the Function URL can set `x-vercel-forwarded-for` to any address. That caller can spread failures over made-up addresses and slip past the per-IP limits. The per-account limits (100 an hour), the per-client limit at the token endpoint, the 5-try code challenge and the daily email cap still hold, so an account can't be guessed faster than 100 tries an hour. Follow-up 2 tracks closing it.
- **D7 TOTP drift window (6.5.5).** A code is accepted one 30-second step early or late, because phone clocks drift; each step still works only once.

## Known risks

- **Per-client throttle at the token endpoint.** 100 wrong secrets an hour for one client id, from any addresses, block every code swap for that client for the rest of the hour, which stops new sign-ins to that app. Existing app sessions keep working. Accepted for now: a client id is public but the endpoint is only useful to the app's back-end, and the block is logged; follow-up 3 tracks a fix if it is ever used.

## Follow-ups

1. **Give Accounts its own TOTP key** (closes D5). Add an `operator totp rekey` subcommand that opens every authenticator secret with the shared key and seals it again under a new key version kept only by Accounts, in one transaction. Then remove the shared version from Accounts' `TOTP_KEYS`. DaiBX keeps its own `TOTP_KEYS`, which since api v1.11.0 seals only its sign-in requests, so after the rekey a leak of DaiBX's environment no longer exposes authenticator secrets. Deferred to its own spec, as `tasks.md` says.
2. **Close the direct Function URL path** (closes D6). Options: CloudFront with an origin header in front of the Function URL, or a Function URL with `AWS_IAM` auth behind a signing proxy. Decide when Accounts gains a custom domain.
3. **Token-endpoint lockout.** If the per-client block is ever triggered, key the client limit on client id plus the caller's address only, and rely on the client secret's 256 bits for the rest.

## V3 Web Frontend Security (items Accounts' pages touch)

| # | Level | Requirement (paraphrased) | Status | Where, or why |
| --- | --- | --- | --- | --- |
| 3.2.1 | 1 | Responses can't render in the wrong browser context | Met | pages are `text/html` with `nosniff`; the brand stylesheet is `text/css`; `a_rendered_page_carries_every_security_header` |
| 3.2.2 | 1 | Text is rendered with safe functions | Met | askama escapes every value by default; no template marks a value safe |
| 3.3.1 | 1 | Cookies are `Secure` and prefixed | Met | all five cookies are `__Host-` and `Secure`: `src/core/cookie.rs` |
| 3.3.2 | 2 | Each cookie's `SameSite` fits its purpose | Met | `Lax` for all five: a sign-in that starts from an app arrives as a top-level navigation and must see the session; every state change is a form post that 3.5.1 checks separately |
| 3.3.3 | 2 | Cookies use the `__Host-` prefix unless shared | Met | none are shared with an app |
| 3.3.4 | 2 | Script-hidden values are `HttpOnly` and only sent by `Set-Cookie` | Met | every cookie is `HttpOnly`; the pages run no script at all |
| 3.4.1 | 1 | HSTS is sent for at least a year, including subdomains | Met | Vercel sends a two-year policy on `*.vercel.app`; `max-age=63072000; includeSubDomains; preload` checked on `sp-account.vercel.app` and `sp-account-dev.vercel.app` on 2026-12-09 |
| 3.4.2 | 1 | CORS origins are fixed or allowlisted | Not applicable | no CORS headers are sent; apps call the token endpoint server-to-server |
| 3.4.3 | 2 | A Content Security Policy is sent | Met | `default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, with the app's origin added to `form-action` only on the page that finishes a sign-in: `src/core/middlewares/response_headers.rs` |
| 3.4.4 | 2 | `X-Content-Type-Options: nosniff` is on every response | Met | `src/core/middlewares/response_headers.rs`; `the_health_answer_carries_every_security_header` |
| 3.4.5 | 2 | A referrer policy limits leakage | Met | `Referrer-Policy: no-referrer` on every response, so an email link's token never leaves in a `Referer` |
| 3.4.6 | 2 | `frame-ancestors` prevents embedding | Met | `frame-ancestors 'none'` |
| 3.5.1 | 1 | Cross-origin requests to sensitive functions are rejected | Met | form posts need `Sec-Fetch-Site: same-origin`, or an `Origin` equal to `APP_ORIGIN` when that header is absent, and a form body: `src/core/middlewares/csrf_protection.rs`; `a_form_posted_from_another_site_is_refused_with_403`, `a_json_body_is_refused_with_415`. The token endpoint is exempt and authenticates the client instead |
| 3.5.3 | 1 | Sensitive functions use unsafe HTTP methods | Met | every change is a `POST`. `GET /oauth/end-session` ends a session because OIDC RP-Initiated Logout defines it as a `GET`; it acts only on this browser's own session named in a signed hint (`a_hint_for_another_session_ends_nothing`) |
| 3.5.4 | 2 | Separate applications live on separate hostnames | Met | Accounts and each app have their own `*.vercel.app` host |
| 3.7.2 | 2 | Automatic redirects to other hosts are allowlisted | Met | redirects go only to a client's exact registered URIs (D4 on dev): `a_redirect_that_is_not_registered_exactly_gets_the_error_page`, `an_unregistered_return_address_or_a_bad_hint_gets_the_error_page` |

## V6 Authentication

| # | Level | Requirement (paraphrased) | Status | Where, or why |
| --- | --- | --- | --- | --- |
| 6.1.1 | 1 | Anti-automation controls are documented | Met | "Anti-automation" above |
| 6.1.2 | 2 | A list of context-specific words is documented | Met | "Context-specific words" above |
| 6.1.3 | 2 | All authentication paths are documented | Met | "Sign-in paths" above |
| 6.2.1 | 1 | Passwords are at least 8 characters, 15 recommended | Met | minimum 15: `MIN_PASSWORD_CHARACTERS` in `new_password.rs`; `sign_up_explains_each_invalid_field` |
| 6.2.2 | 1 | Users can change their password | Met | the password form on the account page; `changing_the_password_keeps_this_browser_and_signs_out_the_others_everywhere` |
| 6.2.3 | 1 | Changing it needs the current and new password | Met | it needs the current password and a code: `a_wrong_password_or_a_weak_new_one_changes_nothing` |
| 6.2.4 | 1 | New passwords are checked against at least the top 3,000 that fit the policy | Met | every 15-character-or-longer entry of the NCSC top-100,000 list, plus curated phrases, as SHA-256 digests (`common_password_sha256s.txt`) |
| 6.2.5 | 1 | No composition rules | Met | only length, the common list, context words and the breach check apply |
| 6.2.6 | 1 | Password fields are masked, with an optional reveal | Met, documented deviation | fields are `type="password"`; the pages run no script, so there is no reveal button. The browser's own reveal control and password managers still work |
| 6.2.7 | 1 | Paste and password managers work | Met | no paste blocking; `autocomplete` is `current-password` or `new-password` on every field |
| 6.2.8 | 1 | Passwords are verified exactly as typed | Met | never trimmed, case-folded or truncated; over 128 characters is refused, not cut |
| 6.2.9 | 2 | Passwords of at least 64 characters are allowed | Met | up to 128: `MAX_PASSWORD_CHARACTERS` |
| 6.2.10 | 2 | No forced periodic rotation | Met | a password stays valid until the person changes or resets it |
| 6.2.11 | 2 | The context words are enforced | Met | refused at sign-up, change and reset: `new_password.rs` tests |
| 6.2.12 | 2 | New passwords are checked against breached passwords | Met | Have I Been Pwned range API with padding (`src/features/password_policy/data_sources/hibp/`); `sign_up_refuses_a_password_found_in_breaches`. If it doesn't answer in 2 seconds, the local checks still apply and the skip is logged |
| 6.3.1 | 1 | Brute-force controls are implemented as documented | Met, documented deviation (D6) | `src/features/throttling/`; `repeated_failures_are_throttled`, `wrong_codes_are_throttled_across_challenges`, `repeated_wrong_secrets_from_one_address_are_slowed_down` |
| 6.3.2 | 1 | No default accounts | Met | accounts exist only through sign-up, invite-only unless open sign-ups are switched on; the operator CLI can't sign in |
| 6.3.3 | 2 | Multi-factor authentication is required | Met | an authenticator is set up before first use; every sign-in needs a code or a remembered device created by a code |
| 6.3.4 | 2 | No undocumented paths; strength is consistent | Met | "Sign-in paths" above |
| 6.4.1 | 1 | Initial secrets are random, expire, and can't become the password | Met | invite codes: 130 random bits, single use, 7 days; verification links: 256 bits, single use, 24 hours |
| 6.4.2 | 1 | No password hints or secret questions | Met | none exist |
| 6.4.3 | 2 | Password reset doesn't bypass MFA | Met | reset ends at the code step: `a_reset_ends_every_session_and_device_and_still_asks_for_a_code` |
| 6.4.4 | 2 | Replacing a lost factor needs the same proof as enrolment | Met | the password plus a recovery code issued at enrolment: `starting_a_replacement_needs_the_password_and_a_code` |
| 6.5.1 | 2 | Recovery codes and TOTP codes work once | Met | `an_authenticator_code_that_was_already_used_is_refused`, `a_recovery_code_signs_in_once_however_it_is_typed` |
| 6.5.2 | 2 | Secrets under 112 bits are stored with a password hash and salt | Met | recovery codes (60 bits) use Argon2id with a 128-bit salt; every 256-bit token uses SHA-256, which the requirement allows. Sets moved from DaiBX keep their original hashes until regenerated |
| 6.5.3 | 2 | Secrets come from a CSPRNG | Met | `src/core/security/random_bytes.rs` (operating-system randomness) |
| 6.5.4 | 2 | Recovery codes have at least 20 bits of entropy | Met | 12 Crockford symbols, 60 bits |
| 6.5.5 | 2 | TOTP codes live 30 seconds; out-of-band codes 10 minutes | Met, documented deviation (D7) | 30-second steps with one step of drift. There are no out-of-band authenticators: emailed links never create a session |
| 6.6.1 | 2 | Phone and SMS codes are restricted | Not applicable | no phone or SMS codes |
| 6.6.2 | 2 | Out-of-band codes are bound to their request | Not applicable | no out-of-band authenticators; emailed links are bound to one user and one purpose anyway |
| 6.6.3 | 2 | Out-of-band codes are rate limited | Not applicable | no out-of-band authenticators |
| 6.8.1 | 2 | Identities can't be spoofed across identity providers | Not applicable | Accounts trusts no external identity provider; it is the only one, and every app identifies people by its `sub` |
| 6.8.2 | 2 | Assertion signatures are validated | Met | the only assertion Accounts accepts is its own ID token as `id_token_hint`, checked for signature, `alg`, `kid` and `iss` before use: `src/features/oauth/entities/end_session_query.rs` |
| 6.8.3 | 2 | SAML assertions are used once | Not applicable | no SAML |
| 6.8.4 | 2 | Authentication strength from an IdP is checked | Not applicable | Accounts is the identity provider and always requires two factors; apps can't ask for less |

## V7 Session Management

| # | Level | Requirement (paraphrased) | Status | Where, or why |
| --- | --- | --- | --- | --- |
| 7.1.1 | 2 | Idle and absolute limits are documented, with any NIST deviation justified | Met, documented deviation (D3) | "Session lifetimes and concurrency" above |
| 7.1.2 | 2 | Concurrent-session behaviour is documented | Met | "Session lifetimes and concurrency" above |
| 7.1.3 | 2 | Federated session coordination is documented | Met | "Single sign-on between Accounts and the apps" above |
| 7.2.1 | 1 | Session tokens are verified by the backend | Met | `CurrentSession` looks up every access token in Postgres: `src/features/sessions/entities/current_session.rs` |
| 7.2.2 | 1 | Session tokens are dynamic, not static secrets | Met | new opaque tokens per session and per renewal |
| 7.2.3 | 1 | Reference tokens are unique, CSPRNG-made, at least 128 bits | Met | 256 bits: `src/core/security/opaque_token.rs` |
| 7.2.4 | 1 | Authentication issues a new token and ends the old one | Met | `signing_in_again_ends_the_session_this_browser_already_had`; renewal rotates both tokens |
| 7.3.1 | 2 | An inactivity timeout forces re-authentication | Met | 7 days: `a_session_idle_over_7_days_or_older_than_30_days_is_over` |
| 7.3.2 | 2 | An absolute lifetime forces re-authentication | Met | 30 days, and a renewed refresh token never outlives it: `a_renewed_refresh_token_never_outlives_the_30_day_session` |
| 7.4.1 | 1 | Ended sessions can't be used again | Met | `a_revoked_session_or_an_expired_access_token_is_refused` |
| 7.4.2 | 1 | Deleting an account ends all its sessions | Met | sessions cascade with the user row, and every app is told to erase: `deleting_erases_the_account_at_once_and_tells_every_app_to_erase` |
| 7.4.3 | 2 | Other sessions can be ended after an authentication factor changes | Met | automatic: a password change or authenticator replacement ends the other sessions everywhere; a reset ends all of them and forgets remembered devices |
| 7.4.4 | 2 | Sign-out is easy to reach on every authenticated page | Met | a sign-out button in the header of every account page: `templates/layouts/account.html` |
| 7.4.5 | 2 | Administrators can end a user's sessions or everyone's | Met | Accounts has no admin accounts; the operator runs `ops/end-account-sessions.sql` (with `-v account_email=…`) or `ops/end-all-sessions.sql`, which end the Accounts sessions and queue a logout for every app in the same transaction |
| 7.5.1 | 2 | Changing security-relevant attributes needs full re-authentication | Met | email, password, recovery codes, authenticator and deletion need the password and a code: `new_codes_need_the_password_and_a_code`, `a_wrong_password_or_code_sends_nothing`, `the_wrong_confirmation_or_code_deletes_nothing` |
| 7.5.2 | 2 | Users can see their sessions and end any after re-authenticating | Met | the account page's devices list; `signing_out_another_device_needs_the_password_and_ends_only_that_one`, `signing_out_everywhere_ends_every_session_and_tells_every_app` |
| 7.6.1 | 2 | Relying-party and identity-provider sessions behave as documented | Met | "Single sign-on between Accounts and the apps" above; `oauth/end_session.rs`, `app_messages/delivery.rs` |
| 7.6.2 | 2 | Sessions are created only by an explicit user action | Met | only a submitted code, a completed setup, or a password sign-in on a remembered device creates an Accounts session; an app's authorization request never creates one |

## V9 Self-contained Tokens

Accounts issues two kinds: ID tokens (to an app's back-end, from the token endpoint) and logout tokens (to an app's back-channel URI). The only self-contained token it accepts is its own ID token as `id_token_hint`.

| # | Level | Requirement (paraphrased) | Status | Where, or why |
| --- | --- | --- | --- | --- |
| 9.1.1 | 1 | Token signatures are validated before use | Met | `verify_es256_jwt` runs before any claim is read: `src/core/security/es256_jwt.rs`, `src/features/oauth/entities/end_session_query.rs` |
| 9.1.2 | 1 | Only allowlisted token algorithms are accepted | Met | the header must say `ES256`; `none` and every other value are refused: `refuses_alg_none` in `es256_jwt.rs` |
| 9.1.3 | 1 | Token keys come from trusted sources | Met | only the keys in Accounts' own `ID_TOKEN_KEYS`; a token's `kid` must name one, and no key is ever taken from the token: `src/core/security/id_token_keyring.rs` |
| 9.2.1 | 1 | Token validity times are enforced | Met | issued tokens carry `iat` and `exp` (5 minutes for ID tokens, 2 for logout tokens). An `id_token_hint` may be expired, as OIDC RP-Initiated Logout allows; it only names a session, which must still be this browser's live session |
| 9.2.2 | 2 | Token type and purpose are checked | Met | ID tokens carry `typ: JWT` and a `nonce`; logout tokens carry `typ: logout+jwt`, an `events` claim and no `nonce`, so neither passes for the other at an app (DaiBX checks both). The hint must carry `sid`, `sub` and `aud` |
| 9.2.3 | 2 | Token audience is checked | Met | a hint's `aud` names the app whose post-sign-out URI must match exactly: `an_unregistered_return_address_or_a_bad_hint_gets_the_error_page` |
| 9.2.4 | 2 | Tokens for different audiences are distinguishable | Met | every token's `aud` and `azp` are one client id |

## V10 OAuth and OIDC

Accounts is the authorization server and OpenID Provider. Rows written for clients or resource servers point to DaiBX's record.

| # | Level | Requirement (paraphrased) | Status | Where, or why |
| --- | --- | --- | --- | --- |
| 10.1.1 | 2 | Tokens go only to components that need them | Met | the ID token goes only to the app's back-end, in the token endpoint's response; the browser only ever carries the one-time code |
| 10.1.2 | 2 | Authorization responses match the started flow | Not applicable here | a client requirement: DaiBX binds `state` to a cookie and a stored request. Accounts returns `state` unchanged on every response |
| 10.2.1 | 2 | The code flow resists request forgery | Met | Accounts requires PKCE `S256` and `state`, and refuses a request without them: `a_request_without_s256_pkce_gets_the_error_page` |
| 10.2.2 | 2 | Clients resist mix-up attacks | Met | every authorization response, success or error, carries `iss` (RFC 9207), and the discovery document says so: `other_mistakes_go_back_to_the_app_with_error_state_and_iss`, `lists_only_the_supported_flow_choices` |
| 10.3.1 | 2 | Access tokens are checked for audience | Not applicable | Accounts issues no access tokens and has no resource server |
| 10.3.2 | 2 | Delegated claims are enforced | Not applicable | no access tokens or delegated scopes |
| 10.3.3 | 2 | Users are identified by claims that can't be reassigned | Met | `sub` is the account's UUID, never reused and never the email |
| 10.3.4 | 2 | Authentication strength in tokens is verified | Not applicable | every sign-in is two-factor; there is no weaker level to tell apart |
| 10.4.1 | 1 | Redirect URIs match an exact allowlist | Met, documented deviation (D4) | exact string match in prod: `a_redirect_that_is_not_registered_exactly_gets_the_error_page`; preview patterns on dev only |
| 10.4.2 | 1 | Authorization codes work once | Met | `a_reused_code_is_refused_and_ends_the_session_behind_it_everywhere` |
| 10.4.3 | 1 | Authorization codes are short-lived | Met | 60 seconds: `AUTHORIZATION_CODE_VALID_FOR_SECONDS`; `an_expired_or_made_up_code_is_an_invalid_grant` |
| 10.4.4 | 1 | Clients get only the grants they need | Met | `authorization_code` is the only grant: `other_grants_and_missing_fields_are_refused` |
| 10.4.5 | 1 | Refresh token replay is mitigated | Not applicable | no refresh tokens are issued to clients |
| 10.4.6 | 2 | PKCE is required | Met | `S256` only, checked at the token endpoint: `another_app_redirect_or_verifier_is_an_invalid_grant_and_leaves_the_code` |
| 10.4.7 | 2 | Dynamic client registration is controlled | Not applicable | no dynamic registration; clients come only from the operator CLI |
| 10.4.8 | 2 | Refresh tokens have an absolute expiry | Not applicable | no refresh tokens are issued to clients |
| 10.4.9 | 2 | Users can revoke tokens | Met | clients hold no tokens beyond their own sessions; the account page signs the person out of any one app or all of them: `signing_out_of_one_app_tells_only_that_app` |
| 10.4.10 | 2 | Confidential clients authenticate | Met | HTTP Basic with a 256-bit secret, compared by hash in constant time: `a_wrong_secret_an_unknown_app_or_no_credentials_is_an_invalid_client` |
| 10.4.11 | 2 | Clients get only the scopes they need | Met | `openid` is required and no other scope grants more; the ID token carries only the claims listed under "Clients and tokens" |
| 10.5.1 | 2 | ID token replay is prevented | Met | `nonce` is required on every authorization request and copied into the ID token for the client to check |
| 10.5.2 | 2 | Users are identified by stable ID token claims | Met | `sub` is the account's UUID; email changes don't change it |
| 10.5.3 | 2 | Authorization server metadata is verified | Met | the discovery document's `issuer` equals `APP_ORIGIN`, the address it is served from: `get_discovery.rs` and `discovery.rs` tests |
| 10.5.4 | 2 | ID token audience is checked | Met | each ID token's `aud` and `azp` are the one client that swapped the code: `a_good_code_buys_one_signed_id_token_and_nothing_else`. Clients check it (DaiBX's record) |
| 10.5.5 | 2 | Back-channel logout is protected | Met | logout and erase tokens are ES256-signed, 2 minutes long, carry a unique `jti`, no `nonce`, and go only to the client's registered back-channel URI: `an_app_answering_200_gets_a_signed_logout_token_and_the_message_is_delivered` |
| 10.6.1 | 2 | Only safe response types are allowed | Met | `code` only; anything else returns `unsupported_response_type` |
| 10.6.2 | 2 | Forced logout is prevented | Met | end-session acts only when a signed hint names this browser's own live session, and redirects only to an exact registered URI: `a_hint_for_another_session_ends_nothing` |
| 10.7.1 | 2 | Users consent to each authorization | Not applicable | first-party clients of the same controller only; see "Clients and tokens" |
| 10.7.2 | 2 | Consent screens are clear | Not applicable | no consent screen, for the same reason. The sign-in page names the app the person is signing in to |
| 10.7.3 | 2 | Users can review and revoke consent | Met | the account page's apps list shows every app used, with first and last use, and signs the person out of any one |

## V11 Cryptography (items Accounts touches)

| # | Level | Requirement (paraphrased) | Status | Where, or why |
| --- | --- | --- | --- | --- |
| 11.1.1 | 2 | A key management policy is documented | Met, documented deviation (D5) | "Key management and cryptography inventory" above |
| 11.1.2 | 2 | A cryptographic inventory is kept | Met | "Key management and cryptography inventory" above |
| 11.2.1 | 2 | Industry-validated crypto implementations are used | Met | maintained RustCrypto crates (`p256`, `aes-gcm`, `argon2`, `sha2`) and `getrandom`: `src/core/security/` |
| 11.2.2 | 2 | Algorithms and parameters can be changed | Met | signing and encryption keys are versioned (`id_token_keyring.rs`, `totp_secret_cipher.rs`), and password hashes are upgraded at sign-in (`a_password_stored_with_outdated_settings_is_rehashed`) |
| 11.2.3 | 2 | Primitives give at least 128 bits of security | Met | P-256 (128-bit), AES-256-GCM, SHA-256 |
| 11.3.3 | 2 | Encrypted data is protected from modification | Met | authenticated encryption bound to the user id: `totp_secret_cipher.rs` |
| 11.4.1 | 1 | Only approved hash functions are used | Met, documented deviation (D2) | see D2 |
| 11.4.2 | 2 | Passwords use an approved slow hash | Met | Argon2id at 19 MiB, 2 passes: `src/core/security/password_hash.rs` |
| 11.4.3 | 2 | Hashes used for integrity are collision resistant | Met, documented deviation (D2) | see D2; token signatures use SHA-256 |
| 11.5.1 | 2 | Unguessable values come from a CSPRNG with 128 bits or more | Met | codes, tokens, secrets and `jti` values are 32 bytes from the operating system |
| 11.6.1 | 2 | Key generation and signatures use approved algorithms | Met | ECDSA P-256 with SHA-256 (ES256); signatures are deterministic per RFC 6979 in `p256` |

## V13 Configuration (items Accounts touches)

| # | Level | Requirement (paraphrased) | Status | Where, or why |
| --- | --- | --- | --- | --- |
| 13.1.1 | 2 | All communication needs are documented | Met | "Services Accounts talks to" above |
| 13.2.1 | 2 | Backend connections use individual service accounts | Met | the app connects as `accounts_app`; migrations and the operator CLI use the owner role; DaiBX's `daibx_app` has no rights in `accounts`, and `accounts_app` has none in `public`: `ops/create-accounts-role.sql` |
| 13.2.2 | 2 | Backend connections use least privilege | Met | `accounts_app` gets table reads and writes only, with the security log append-only and no DDL |
| 13.2.3 | 2 | Service credentials aren't defaults | Met | Supabase and Gmail issue no default passwords; client secrets are random |
| 13.2.4 | 2 | Outbound destinations are allowlisted | Met | "Services Accounts talks to" above |
| 13.2.5 | 2 | The server can reach only allowlisted resources | Met | "Services Accounts talks to" above; `src/core/http_client.rs` follows no redirects |
| 13.3.1 | 2 | Backend secrets live in a secrets manager | Met, documented deviation (D1) | see D1 |
| 13.3.2 | 2 | Access to secrets follows least privilege | Met | each function holds only its own settings, and its AWS role can only write logs |
| 13.4.1 | 1 | Source control metadata isn't deployed or reachable | Met | a compiled binary with embedded assets is deployed; unknown paths render the not-found page (`an_unknown_path_renders_the_not_found_page_in_the_layout`) |
| 13.4.2 | 2 | Debug modes are off in production | Met | release builds from the `build` job in `.github/workflows/ci.yml` |
| 13.4.3 | 2 | Directory listings aren't exposed | Met | assets are served by exact name from the binary (`an_unknown_asset_renders_the_not_found_page`) |
| 13.4.5 | 2 | Documentation and monitoring endpoints aren't exposed | Met | `/health` says only `ok`; the discovery document and JWKS are public by design |

## V16 Security Logging and Error Handling (items Accounts touches)

| # | Level | Requirement (paraphrased) | Status | Where, or why |
| --- | --- | --- | --- | --- |
| 16.1.1 | 2 | A log inventory exists | Met | "Log inventory" above |
| 16.2.1 | 2 | Log entries carry when, where, who and what | Met | JSON lines with time, route, status and `security_ref`: `src/core/logging.rs`, `src/core/middlewares/refusal_log.rs` |
| 16.2.2 | 2 | Log times are synchronized and in UTC | Met | UTC timestamps from the Lambda clock: `src/core/logging.rs` |
| 16.2.3 | 2 | Logs go only to documented destinations | Met | "Log inventory" above |
| 16.2.4 | 2 | Logs use a format the processor can read | Met | one JSON object per line, read by CloudWatch |
| 16.2.5 | 2 | Sensitive data is logged only as its level allows | Met | codes, tokens, secrets and form bodies are never logged; the breached-password error drops the hash prefix |
| 16.3.1 | 2 | Authentication attempts are logged | Met | sign-ins, failures, issued codes and issued ID tokens are security events (`src/features/security_log/entities/security_event.rs`); a wrong client secret at the token endpoint is logged as a refused `401` |
| 16.3.2 | 2 | Failed authorization is logged | Met | every refused request is logged with its route template and status: `src/core/middlewares/refusal_log.rs` |
| 16.3.3 | 2 | Security events and bypass attempts are logged | Met | refused hints, unregistered redirect URIs and wrong client secrets are logged as refused requests; a reused code or refresh token is also a security event (`CodeReuseDetected`, `RefreshTokenReuseDetected`) |
| 16.3.4 | 2 | Unexpected errors and control failures are logged | Met | `src/core/error.rs`; failed app messages are kept with their last status and listed by `operator messages failed` |
| 16.4.1 | 2 | Log data is encoded against injection | Met | JSON encoding keeps a line break inside one entry: `src/core/logging.rs` tests |
| 16.4.2 | 2 | Logs are protected from access and change | Met | the app role can only add and read security log rows; CloudWatch is readable only by the owner's AWS account |
| 16.4.3 | 2 | Logs go to a logically separate system | Met | CloudWatch is separate from the functions, whose AWS role can only write to it |
| 16.5.1 | 2 | Errors return a generic message | Met | pages show a safe message; OAuth errors use the standard codes only |
| 16.5.2 | 2 | The app stays secure when external services fail | Met | an app that can't be reached is retried for 7 days; a mail failure rolls back the sign-up (`sign_up_rolls_back_entirely_when_the_verification_email_fails`); a slow breach check falls back to the local checks |
| 16.5.3 | 2 | Failures don't open access | Met | errors end the request and roll back its transaction: `src/core/error.rs` |
