use qrcode::{Color, EcLevel, QrCode};

const QUIET_ZONE_MODULES: usize = 2;

pub fn render_qr_svg(qr_text: &str) -> Option<String> {
    let qr_code = QrCode::with_error_correction_level(qr_text.as_bytes(), EcLevel::M).ok()?;
    let module_width = qr_code.width();
    let canvas_width = module_width + 2 * QUIET_ZONE_MODULES;
    let mut dark_modules = String::new();
    for (module_index, module_color) in qr_code.to_colors().into_iter().enumerate() {
        if module_color == Color::Dark {
            let column = module_index % module_width + QUIET_ZONE_MODULES;
            let row = module_index / module_width + QUIET_ZONE_MODULES;
            dark_modules.push_str(&format!("M{column} {row}h1v1h-1z"));
        }
    }
    Some(format!(
        "<svg viewBox=\"0 0 {canvas_width} {canvas_width}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR code for your authenticator app\"><rect width=\"{canvas_width}\" height=\"{canvas_width}\" fill=\"#ffffff\"/><path fill=\"#0a0f0d\" d=\"{dark_modules}\"/></svg>"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draws_an_svg_with_a_quiet_zone_and_no_scripts() {
        let qr_svg = render_qr_svg("otpauth://totp/Accounts:person%40example.com?secret=ABC")
            .expect("the text fits in a QR code");

        assert!(qr_svg.starts_with("<svg viewBox=\"0 0 "));
        assert!(qr_svg.contains("<path fill=\"#0a0f0d\" d=\"M"));
        assert!(!qr_svg.contains("script"));
        assert!(!qr_svg.contains("style"));
    }
}
