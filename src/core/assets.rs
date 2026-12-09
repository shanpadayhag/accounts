use axum::extract::Path;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};

use crate::core::error::AppError;

const ASSET_CACHE: HeaderValue = HeaderValue::from_static("public, max-age=3600");

struct Asset {
    path: &'static str,
    content_type: &'static str,
    bytes: &'static [u8],
}

const ASSETS: [Asset; 8] = [
    Asset {
        path: "accounts.css",
        content_type: "text/css; charset=utf-8",
        bytes: include_bytes!("../../assets/accounts.css"),
    },
    Asset {
        path: "accounts.svg",
        content_type: "image/svg+xml",
        bytes: include_bytes!("../../assets/accounts.svg"),
    },
    Asset {
        path: "clients/daibx.svg",
        content_type: "image/svg+xml",
        bytes: include_bytes!("../../assets/clients/daibx.svg"),
    },
    Asset {
        path: "clients/study-aid.svg",
        content_type: "image/svg+xml",
        bytes: include_bytes!("../../assets/clients/study-aid.svg"),
    },
    Asset {
        path: "clients/savings-tracker.svg",
        content_type: "image/svg+xml",
        bytes: include_bytes!("../../assets/clients/savings-tracker.svg"),
    },
    Asset {
        path: "fonts/Geist-Variable.woff2",
        content_type: "font/woff2",
        bytes: include_bytes!("../../assets/fonts/Geist-Variable.woff2"),
    },
    Asset {
        path: "fonts/GeistMono-Variable.woff2",
        content_type: "font/woff2",
        bytes: include_bytes!("../../assets/fonts/GeistMono-Variable.woff2"),
    },
    Asset {
        path: "fonts/OFL.txt",
        content_type: "text/plain; charset=utf-8",
        bytes: include_bytes!("../../assets/fonts/OFL.txt"),
    },
];

pub fn has_client_logo(logo_file_name: &str) -> bool {
    ASSETS
        .iter()
        .any(|asset| asset.path.strip_prefix("clients/") == Some(logo_file_name))
}

pub async fn get_asset(Path(asset_path): Path<String>) -> Result<Response, AppError> {
    let asset = ASSETS
        .iter()
        .find(|asset| asset.path == asset_path)
        .ok_or(AppError::NotFound)?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static(asset.content_type),
            ),
            (header::CACHE_CONTROL, ASSET_CACHE),
        ],
        asset.bytes,
    )
        .into_response())
}
