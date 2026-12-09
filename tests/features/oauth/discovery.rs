use accounts::core::security::es256_jwt::{published_key_from_jwk, verify_es256_jwt};
use axum::http::StatusCode;
use serde_json::json;
use sqlx::PgPool;

use crate::support::{
    APP_ORIGIN, build_test_app, get, header_text, response_json, test_app_config,
};

#[sqlx::test]
async fn lists_only_the_supported_flow_choices(db_pool: PgPool) {
    let response = get(build_test_app(db_pool), "/.well-known/openid-configuration").await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header_text(&response, "cache-control"),
        "public, max-age=3600"
    );
    let discovery = response_json(response).await;
    assert_eq!(discovery["issuer"], APP_ORIGIN);
    assert_eq!(
        discovery["authorization_endpoint"],
        format!("{APP_ORIGIN}/oauth/authorize")
    );
    assert_eq!(discovery["jwks_uri"], format!("{APP_ORIGIN}/oauth/jwks"));
    assert_eq!(discovery["response_types_supported"], json!(["code"]));
    assert_eq!(
        discovery["code_challenge_methods_supported"],
        json!(["S256"])
    );
    assert_eq!(
        discovery["id_token_signing_alg_values_supported"],
        json!(["ES256"])
    );
    assert_eq!(
        discovery["authorization_response_iss_parameter_supported"],
        true
    );
    assert_eq!(discovery["backchannel_logout_supported"], true);
}

#[sqlx::test]
async fn publishes_public_keys_that_verify_issued_tokens(db_pool: PgPool) {
    let response = get(build_test_app(db_pool), "/oauth/jwks").await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header_text(&response, "cache-control"),
        "public, max-age=3600"
    );
    let jwks = response_json(response).await;
    let published_jwk = &jwks["keys"][0];
    assert_eq!(published_jwk["kid"], "k1");
    assert!(published_jwk.get("d").is_none());
    let published_key = published_key_from_jwk(published_jwk).expect("the JWK should parse");
    let token = test_app_config()
        .id_token_keyring
        .sign("JWT", &json!({ "sub": "abc" }));
    assert!(verify_es256_jwt(&token, &[published_key]).is_ok());
}
