<a id="readme-top"></a>

[![Contributors][contributors-shield]][contributors-url]
[![Forks][forks-shield]][forks-url]
[![Stargazers][stars-shield]][stars-url]
[![Issues][issues-shield]][issues-url]
[![MIT License][license-shield]][license-url]

<br />
<div align="center">
  <h3 align="center">Accounts</h3>

  <p align="center">
    One sign-in for DaiBX, Study Aid and Savings Tracker.
    <br />
    <a href="#usage"><strong>Explore the endpoints »</strong></a>
    <br />
    <br />
    <a href="https://github.com/shanpadayhag/accounts/issues/new?labels=bug">Report Bug</a>
    ·
    <a href="https://github.com/shanpadayhag/accounts/issues/new?labels=enhancement">Request Feature</a>
  </p>
</div>

<details>
  <summary>Table of Contents</summary>
  <ol>
    <li>
      <a href="#about-the-project">About The Project</a>
      <ul>
        <li><a href="#built-with">Built With</a></li>
      </ul>
    </li>
    <li>
      <a href="#getting-started">Getting Started</a>
      <ul>
        <li><a href="#prerequisites">Prerequisites</a></li>
        <li><a href="#installation">Installation</a></li>
      </ul>
    </li>
    <li><a href="#usage">Usage</a></li>
    <li><a href="#roadmap">Roadmap</a></li>
    <li><a href="#contributing">Contributing</a></li>
    <li><a href="#license">License</a></li>
    <li><a href="#contact">Contact</a></li>
    <li><a href="#acknowledgments">Acknowledgments</a></li>
  </ol>
</details>

## About The Project

Accounts is the one account shared by DaiBX, Study Aid and Savings Tracker. A person signs up once, signs in once, and uses any of the apps with it. Each app keeps its own data; Accounts holds only who the person is and how they prove it.

It's an OpenID Connect provider for first-party apps: each app sends the browser here to sign in, gets a one-time code back, and swaps it from its own backend for a signed ID token. Apps never see a password or an authenticator code.

One Axum application serves both the protocol endpoints and the pages, as server-rendered HTML forms with no JavaScript. It runs as a single AWS Lambda function, with Postgres on Supabase as its only store, and a Vercel project that only rewrites every path to the Lambda gives it a free `*.vercel.app` address.

The code is organised by feature (`src/features/<feature>/`). What no single feature owns lives in `src/core/`. Page templates are in `templates/`, and the stylesheet, fonts and logos in `assets/`.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

### Built With

[![Rust][rust-shield]][rust-url]
[![Axum][axum-shield]][axum-url]
[![PostgreSQL][postgres-shield]][postgres-url]
[![AWS Lambda][lambda-shield]][lambda-url]

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Getting Started

### Prerequisites

- Rust 1.99 or later
- [cargo-lambda](https://www.cargo-lambda.info/) to run and build the Lambda function
  ```sh
  cargo install cargo-lambda --locked
  ```
- PostgreSQL 16 (no Docker needed)
  ```sh
  brew install postgresql@16
  ```
- Mailpit, for the email tests
  ```sh
  brew install mailpit
  ```

### Installation

1. Clone the repo
   ```sh
   git clone git@github.com:shanpadayhag/accounts.git
   cd accounts
   ```
2. Create a local Postgres cluster inside the repo (ignored by git), on port 55441
   ```sh
   LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 initdb -D .postgres/data -U postgres --auth=trust --locale=C --encoding=UTF8
   ```
3. Start it, and create the database
   ```sh
   LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 pg_ctl -D .postgres/data -o "-p 55441 -k ''" -l .postgres/log start
   createdb -h localhost -p 55441 -U postgres accounts
   ```
   Stop it with `pg_ctl -D .postgres/data stop -m fast`.
4. Copy the environment file, and put a fresh `openssl rand -base64 32` value in `TOTP_KEYS` and in `ID_TOKEN_KEYS`
   ```sh
   cp .env.example .env
   ```
5. Apply the migrations
   ```sh
   set -a; . ./.env; set +a
   cargo run --bin operator -- migrate
   ```
6. Start [Mailpit](https://mailpit.axllent.org/), which catches every email locally, and run the tests. Each test gets its own fresh database on the local cluster.
   ```sh
   mailpit --smtp 127.0.0.1:1025 --listen 127.0.0.1:8025
   cargo test
   ```

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Usage

Run Accounts locally on port 9000, with its pages at http://localhost:9000/sign-in and the emails it sends at http://localhost:8025:

```sh
cargo lambda watch --bin accounts --env-file .env
```

Register an app, an invite, or look at the messages waiting for apps, with the operator tool. It connects with `DATABASE_URL` and prints a new client secret once:

```sh
cargo run --bin operator -- client create daibx --name DaiBX --logo daibx.svg \
  --colors '#2563eb,#ffffff,#1d4ed8,#60a5fa,#0b1220,#93c5fd' \
  --redirect-uri http://localhost:3000/backend/auth/callback \
  --post-sign-out-uri http://localhost:3000/sign-in \
  --backchannel-uri http://localhost:3000/backend/auth/backchannel
cargo run --bin operator -- invite create
cargo run --bin operator -- messages failed
```

With no command, `cargo run --bin operator` lists every command. The `scheduler` binary is the minute job that retries messages to apps and sends sign-in alerts; in AWS it runs on an EventBridge schedule.

| Method | Path | What it does |
| --- | --- | --- |
| GET | `/.well-known/openid-configuration` | the discovery document |
| GET | `/oauth/jwks` | the public keys that verify ID and logout tokens |
| GET | `/oauth/authorize` | starts a sign-in for an app: code flow, PKCE `S256`, `state` and `nonce` required |
| POST | `/oauth/token` | swaps a one-time code for an ID token; the app authenticates with HTTP Basic |
| GET | `/oauth/end-session` | signs this browser out and returns to the app |
| GET, POST | `/sign-in`, `/sign-up`, `/forgot-password`, `/reset-password`, `/verify-email` | the sign-in pages, branded for the app that sent the person |
| GET, POST | `/account` and below | the account page: profile, email, password, authenticator, recovery codes, devices, apps and deletion |
| GET | `/brand/{client}.css` | an app's brand colors |
| GET | `/assets/{path}` | the stylesheet, fonts and logos, cached for an hour |
| GET | `/health` | `200 {"status":"ok"}` when the database answers, `500` when it doesn't |

Every page and answer carries a strict content security policy, `Cache-Control: no-store` (assets excepted), `Referrer-Policy: no-referrer` and `X-Content-Type-Options: nosniff`. The security and privacy records are in `docs/security/`. The operator ends one person's sessions, or everyone's, with `ops/end-account-sessions.sql` or `ops/end-all-sessions.sql`, and schedules the daily clean-up once per environment with `ops/schedule-purge.sql`.

The static page designs are in `design/`. Rebuild them with `python3 design/build.py`, and open `design/review.html` to see every page in light and dark.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Roadmap

- [x] Service scaffold
- [x] Sign-up, sign-in, authenticator and recovery codes
- [x] OpenID Connect: authorize, token, keys and discovery
- [x] Back-channel sign-out and erasure for every app
- [x] Account page
- [ ] DaiBX as the first client, on dev and prod
- [ ] Study Aid and Savings Tracker as clients
- [ ] Its own authenticator key, apart from DaiBX's

See the [open issues](https://github.com/shanpadayhag/accounts/issues) for a full list of proposed features (and known issues).

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Contributing

Contributions are what make the open source community such an amazing place to learn, inspire, and create. Any contributions you make are **greatly appreciated**.

If you have a suggestion that would make this better, please fork the repo and create a pull request. You can also simply open an issue with the tag "enhancement".

1. Fork the Project
2. Create your Feature Branch (`git checkout -b feature/AmazingFeature`)
3. Commit your Changes (`git commit -m 'feat: add some AmazingFeature'`)
4. Push to the Branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## License

Distributed under the MIT License. See `LICENSE` for more information. The Geist fonts in `assets/fonts/` are under the SIL Open Font License (`assets/fonts/OFL.txt`).

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Contact

Shan Padayhag - shanpadayhag@gmail.com

Project Link: [https://github.com/shanpadayhag/accounts](https://github.com/shanpadayhag/accounts)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Acknowledgments

- [Best-README-Template](https://github.com/othneildrew/Best-README-Template)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- [OAuth 2.0 Security Best Current Practice (RFC 9700)](https://www.rfc-editor.org/rfc/rfc9700)
- [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)
- [Geist](https://vercel.com/font)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

[contributors-shield]: https://img.shields.io/github/contributors/shanpadayhag/accounts.svg?style=for-the-badge
[contributors-url]: https://github.com/shanpadayhag/accounts/graphs/contributors
[forks-shield]: https://img.shields.io/github/forks/shanpadayhag/accounts.svg?style=for-the-badge
[forks-url]: https://github.com/shanpadayhag/accounts/network/members
[stars-shield]: https://img.shields.io/github/stars/shanpadayhag/accounts.svg?style=for-the-badge
[stars-url]: https://github.com/shanpadayhag/accounts/stargazers
[issues-shield]: https://img.shields.io/github/issues/shanpadayhag/accounts.svg?style=for-the-badge
[issues-url]: https://github.com/shanpadayhag/accounts/issues
[license-shield]: https://img.shields.io/github/license/shanpadayhag/accounts.svg?style=for-the-badge
[license-url]: https://github.com/shanpadayhag/accounts/blob/master/LICENSE
[rust-shield]: https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white
[rust-url]: https://www.rust-lang.org/
[axum-shield]: https://img.shields.io/badge/Axum-1f2937?style=for-the-badge&logo=rust&logoColor=white
[axum-url]: https://github.com/tokio-rs/axum
[postgres-shield]: https://img.shields.io/badge/PostgreSQL-4169E1?style=for-the-badge&logo=postgresql&logoColor=white
[postgres-url]: https://www.postgresql.org/
[lambda-shield]: https://img.shields.io/badge/AWS_Lambda-FF9900?style=for-the-badge&logo=awslambda&logoColor=white
[lambda-url]: https://aws.amazon.com/lambda/
