pub fn app_redirect_url(redirect_uri: &str, query_pairs: &[(&str, &str)]) -> String {
    let encoded_pairs = serde_urlencoded::to_string(query_pairs).unwrap_or_default();
    let separator = if redirect_uri.contains('?') { '&' } else { '?' };
    format!("{redirect_uri}{separator}{encoded_pairs}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_encoded_pairs_to_the_redirect_uri() {
        assert_eq!(
            app_redirect_url(
                "https://dai-bx.vercel.app/backend/auth/callback",
                &[
                    ("code", "abc"),
                    ("state", "a b&c"),
                    ("iss", "https://accounts.example")
                ]
            ),
            "https://dai-bx.vercel.app/backend/auth/callback?code=abc&state=a+b%26c&iss=https%3A%2F%2Faccounts.example"
        );
    }

    #[test]
    fn keeps_a_query_the_redirect_uri_already_has() {
        assert_eq!(
            app_redirect_url("http://localhost:3000/cb?app=1", &[("code", "abc")]),
            "http://localhost:3000/cb?app=1&code=abc"
        );
    }
}
