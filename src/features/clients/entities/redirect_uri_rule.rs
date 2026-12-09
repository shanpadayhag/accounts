#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RedirectUriError {
    #[error("{0} must be an absolute https address, or http on localhost")]
    NotAbsolute(String),
    #[error("{0} must not carry a fragment")]
    HasFragment(String),
    #[error("{0} may hold at most one * and only in the host")]
    BadPattern(String),
}

pub fn check_redirect_uri(redirect_uri: &str) -> Result<(), RedirectUriError> {
    if redirect_uri.contains('#') {
        return Err(RedirectUriError::HasFragment(redirect_uri.to_owned()));
    }
    let is_https = redirect_uri
        .strip_prefix("https://")
        .is_some_and(|host_and_path| {
            host_and_path.contains('/') && !host_and_path.starts_with('/')
        });
    let is_local_http = [
        "http://localhost:",
        "http://127.0.0.1:",
        "http://localhost/",
    ]
    .iter()
    .any(|local_prefix| redirect_uri.starts_with(local_prefix));
    if !(is_https || is_local_http) || redirect_uri.contains('*') {
        return Err(RedirectUriError::NotAbsolute(redirect_uri.to_owned()));
    }
    Ok(())
}

pub fn check_redirect_uri_pattern(redirect_uri_pattern: &str) -> Result<(), RedirectUriError> {
    let Some(host_and_path) = redirect_uri_pattern.strip_prefix("https://") else {
        return Err(RedirectUriError::NotAbsolute(
            redirect_uri_pattern.to_owned(),
        ));
    };
    let Some((pattern_host, _)) = host_and_path.split_once('/') else {
        return Err(RedirectUriError::NotAbsolute(
            redirect_uri_pattern.to_owned(),
        ));
    };
    if redirect_uri_pattern.contains('#') {
        return Err(RedirectUriError::HasFragment(
            redirect_uri_pattern.to_owned(),
        ));
    }
    if redirect_uri_pattern.matches('*').count() != 1 || !pattern_host.contains('*') {
        return Err(RedirectUriError::BadPattern(
            redirect_uri_pattern.to_owned(),
        ));
    }
    Ok(())
}

pub fn redirect_uri_is_registered(
    redirect_uri: &str,
    registered_uris: &[String],
    registered_patterns: &[String],
) -> bool {
    registered_uris
        .iter()
        .any(|registered_uri| registered_uri == redirect_uri)
        || registered_patterns
            .iter()
            .any(|registered_pattern| pattern_matches(registered_pattern, redirect_uri))
}

fn pattern_matches(registered_pattern: &str, redirect_uri: &str) -> bool {
    let Some((pattern_prefix, pattern_suffix)) = registered_pattern.split_once('*') else {
        return false;
    };
    redirect_uri
        .strip_prefix(pattern_prefix)
        .and_then(|uri_rest| uri_rest.strip_suffix(pattern_suffix))
        .is_some_and(|wildcard_segment| {
            !wildcard_segment.is_empty()
                && wildcard_segment.bytes().all(|segment_byte| {
                    segment_byte.is_ascii_lowercase()
                        || segment_byte.is_ascii_digit()
                        || segment_byte == b'-'
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALLBACK: &str = "https://dai-bx.vercel.app/backend/auth/callback";
    const PREVIEW_PATTERN: &str =
        "https://dai-bx-web-*-shans-projects-a71057cb.vercel.app/backend/auth/callback";

    #[test]
    fn matches_a_registered_uri_only_exactly() {
        let registered_uris = vec![String::from(CALLBACK)];

        assert!(redirect_uri_is_registered(CALLBACK, &registered_uris, &[]));
        for near_miss in [
            "https://dai-bx.vercel.app/backend/auth/callback/",
            "https://dai-bx.vercel.app/backend/auth/callback/extra",
            "https://dai-bx.vercel.app/backend/auth/Callback",
            "https://DAI-BX.vercel.app/backend/auth/callback",
            "https://dai-bx.vercel.app/backend/auth/callback?x=1",
            "http://dai-bx.vercel.app/backend/auth/callback",
        ] {
            assert!(
                !redirect_uri_is_registered(near_miss, &registered_uris, &[]),
                "{near_miss} should not match"
            );
        }
    }

    #[test]
    fn matches_a_preview_address_through_the_pattern() {
        let registered_patterns = vec![String::from(PREVIEW_PATTERN)];

        assert!(redirect_uri_is_registered(
            "https://dai-bx-web-git-release-v3110-shans-projects-a71057cb.vercel.app/backend/auth/callback",
            &[],
            &registered_patterns,
        ));
    }

    #[test]
    fn refuses_pattern_matches_that_span_a_dot_slash_or_are_empty() {
        let registered_patterns = vec![String::from(PREVIEW_PATTERN)];

        for near_miss in [
            "https://dai-bx-web--shans-projects-a71057cb.vercel.app/backend/auth/callback",
            "https://dai-bx-web-evil.example-shans-projects-a71057cb.vercel.app/backend/auth/callback",
            "https://dai-bx-web-a/b-shans-projects-a71057cb.vercel.app/backend/auth/callback",
            "https://dai-bx-web-ABC-shans-projects-a71057cb.vercel.app/backend/auth/callback",
            "https://study-aid-web-abc-shans-projects-a71057cb.vercel.app/backend/auth/callback",
        ] {
            assert!(
                !redirect_uri_is_registered(near_miss, &[], &registered_patterns),
                "{near_miss} should not match"
            );
        }
    }

    #[test]
    fn accepts_https_and_local_http_redirect_uris() {
        assert!(check_redirect_uri(CALLBACK).is_ok());
        assert!(check_redirect_uri("http://localhost:3000/backend/auth/callback").is_ok());
    }

    #[test]
    fn refuses_plain_http_fragments_and_wildcards_in_exact_uris() {
        assert!(check_redirect_uri("http://dai-bx.vercel.app/callback").is_err());
        assert!(check_redirect_uri("https://dai-bx.vercel.app/callback#x").is_err());
        assert!(check_redirect_uri("https://*.vercel.app/callback").is_err());
        assert!(check_redirect_uri("https://dai-bx.vercel.app").is_err());
    }

    #[test]
    fn allows_one_wildcard_in_the_host_of_a_pattern() {
        assert!(check_redirect_uri_pattern(PREVIEW_PATTERN).is_ok());
        assert!(check_redirect_uri_pattern("https://a-*-*.vercel.app/cb").is_err());
        assert!(check_redirect_uri_pattern("https://a.vercel.app/*").is_err());
        assert!(check_redirect_uri_pattern("https://a.vercel.app/cb").is_err());
    }
}
