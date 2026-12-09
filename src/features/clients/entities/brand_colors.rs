pub const MIN_CONTRAST_RATIO: f64 = 4.5;

const PAGE_BACKGROUND_LIGHT: &str = "#f6f7f5";
const PANEL_BACKGROUND_LIGHT: &str = "#ffffff";
const PAGE_BACKGROUND_DARK: &str = "#0c110f";
const PANEL_BACKGROUND_DARK: &str = "#141b18";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrandColors {
    pub brand_light: String,
    pub brand_ink_light: String,
    pub brand_text_light: String,
    pub brand_dark: String,
    pub brand_ink_dark: String,
    pub brand_text_dark: String,
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum BrandColorsError {
    #[error("{0} is not a #rrggbb color")]
    Malformed(String),
    #[error("{pairing} contrast is {contrast_ratio:.2}:1, below 4.5:1")]
    LowContrast {
        pairing: &'static str,
        contrast_ratio: f64,
    },
}

impl BrandColors {
    pub fn checked(self) -> Result<Self, BrandColorsError> {
        let normalised_colors = Self {
            brand_light: normalise_hex_color(&self.brand_light)?,
            brand_ink_light: normalise_hex_color(&self.brand_ink_light)?,
            brand_text_light: normalise_hex_color(&self.brand_text_light)?,
            brand_dark: normalise_hex_color(&self.brand_dark)?,
            brand_ink_dark: normalise_hex_color(&self.brand_ink_dark)?,
            brand_text_dark: normalise_hex_color(&self.brand_text_dark)?,
        };
        let contrast_pairings = [
            (
                "light button text on the button",
                &normalised_colors.brand_ink_light,
                &normalised_colors.brand_light,
            ),
            (
                "light link on the page",
                &normalised_colors.brand_text_light,
                &String::from(PAGE_BACKGROUND_LIGHT),
            ),
            (
                "light link on the panel",
                &normalised_colors.brand_text_light,
                &String::from(PANEL_BACKGROUND_LIGHT),
            ),
            (
                "dark button text on the button",
                &normalised_colors.brand_ink_dark,
                &normalised_colors.brand_dark,
            ),
            (
                "dark link on the page",
                &normalised_colors.brand_text_dark,
                &String::from(PAGE_BACKGROUND_DARK),
            ),
            (
                "dark link on the panel",
                &normalised_colors.brand_text_dark,
                &String::from(PANEL_BACKGROUND_DARK),
            ),
        ];
        for (pairing, foreground_color, background_color) in contrast_pairings {
            let contrast_ratio = contrast_ratio(foreground_color, background_color);
            if contrast_ratio < MIN_CONTRAST_RATIO {
                return Err(BrandColorsError::LowContrast {
                    pairing,
                    contrast_ratio,
                });
            }
        }
        Ok(normalised_colors)
    }

    pub fn to_css(&self) -> String {
        format!(
            ":root {{\n  --brand: light-dark({}, {});\n  --brand-ink: light-dark({}, {});\n  --brand-text: light-dark({}, {});\n}}\n",
            self.brand_light,
            self.brand_dark,
            self.brand_ink_light,
            self.brand_ink_dark,
            self.brand_text_light,
            self.brand_text_dark,
        )
    }
}

fn normalise_hex_color(color_text: &str) -> Result<String, BrandColorsError> {
    let lowercase_color = color_text.trim().to_ascii_lowercase();
    let is_hex_color = lowercase_color.len() == 7
        && lowercase_color.starts_with('#')
        && lowercase_color[1..]
            .bytes()
            .all(|color_byte| color_byte.is_ascii_hexdigit());
    if is_hex_color {
        Ok(lowercase_color)
    } else {
        Err(BrandColorsError::Malformed(color_text.to_owned()))
    }
}

fn contrast_ratio(foreground_color: &str, background_color: &str) -> f64 {
    let foreground_luminance = relative_luminance(foreground_color);
    let background_luminance = relative_luminance(background_color);
    let (lighter_luminance, darker_luminance) = if foreground_luminance > background_luminance {
        (foreground_luminance, background_luminance)
    } else {
        (background_luminance, foreground_luminance)
    };
    (lighter_luminance + 0.05) / (darker_luminance + 0.05)
}

fn relative_luminance(hex_color: &str) -> f64 {
    let channel_at = |channel_start: usize| {
        let channel_value = u8::from_str_radix(&hex_color[channel_start..channel_start + 2], 16)
            .map_or(0.0, f64::from)
            / 255.0;
        if channel_value <= 0.040_45 {
            channel_value / 12.92
        } else {
            ((channel_value + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel_at(1) + 0.7152 * channel_at(3) + 0.0722 * channel_at(5)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn colors(color_values: [&str; 6]) -> BrandColors {
        BrandColors {
            brand_light: color_values[0].to_owned(),
            brand_ink_light: color_values[1].to_owned(),
            brand_text_light: color_values[2].to_owned(),
            brand_dark: color_values[3].to_owned(),
            brand_ink_dark: color_values[4].to_owned(),
            brand_text_dark: color_values[5].to_owned(),
        }
    }

    #[test]
    fn accepts_every_designed_client_palette() {
        for client_palette in [
            [
                "#1c6b56", "#ffffff", "#1c6b56", "#5fc6a6", "#04241b", "#6fd0b1",
            ],
            [
                "#2456f0", "#ffffff", "#2456f0", "#6b92ff", "#050b1f", "#7d9fff",
            ],
            [
                "#b04f3b", "#ffffff", "#a84a37", "#e48a73", "#2a0e07", "#ea9984",
            ],
            [
                "#DBB93E", "#1d1700", "#785c00", "#dbb93e", "#1d1700", "#e3c45e",
            ],
        ] {
            assert!(
                colors(client_palette).checked().is_ok(),
                "{client_palette:?}"
            );
        }
    }

    #[test]
    fn stores_colors_in_lowercase() {
        let checked_colors = colors([
            "#DBB93E", "#1d1700", "#785c00", "#dbb93e", "#1d1700", "#e3c45e",
        ])
        .checked()
        .expect("the palette passes");

        assert_eq!(checked_colors.brand_light, "#dbb93e");
    }

    #[test]
    fn refuses_white_text_on_a_yellow_button() {
        let check_result = colors([
            "#dbb93e", "#ffffff", "#785c00", "#dbb93e", "#1d1700", "#e3c45e",
        ])
        .checked();

        assert!(matches!(
            check_result,
            Err(BrandColorsError::LowContrast {
                pairing: "light button text on the button",
                ..
            })
        ));
    }

    #[test]
    fn refuses_a_link_color_too_faint_on_the_light_page() {
        let check_result = colors([
            "#1c6b56", "#ffffff", "#dbb93e", "#5fc6a6", "#04241b", "#6fd0b1",
        ])
        .checked();

        assert!(matches!(
            check_result,
            Err(BrandColorsError::LowContrast {
                pairing: "light link on the page",
                ..
            })
        ));
    }

    #[test]
    fn refuses_a_link_color_too_dark_on_the_dark_page() {
        let check_result = colors([
            "#1c6b56", "#ffffff", "#1c6b56", "#5fc6a6", "#04241b", "#2456f0",
        ])
        .checked();

        assert!(matches!(
            check_result,
            Err(BrandColorsError::LowContrast {
                pairing: "dark link on the page",
                ..
            })
        ));
    }

    #[test]
    fn refuses_dark_button_text_without_contrast() {
        let check_result = colors([
            "#1c6b56", "#ffffff", "#1c6b56", "#5fc6a6", "#ffffff", "#6fd0b1",
        ])
        .checked();

        assert!(matches!(
            check_result,
            Err(BrandColorsError::LowContrast {
                pairing: "dark button text on the button",
                ..
            })
        ));
    }

    #[test]
    fn refuses_a_malformed_color() {
        assert!(matches!(
            colors([
                "blue", "#ffffff", "#1c6b56", "#5fc6a6", "#04241b", "#6fd0b1"
            ])
            .checked(),
            Err(BrandColorsError::Malformed(_))
        ));
    }

    #[test]
    fn writes_the_three_light_dark_custom_properties() {
        let brand_css = colors([
            "#2456f0", "#ffffff", "#2456f0", "#6b92ff", "#050b1f", "#7d9fff",
        ])
        .to_css();

        assert!(brand_css.contains("--brand: light-dark(#2456f0, #6b92ff);"));
        assert!(brand_css.contains("--brand-ink: light-dark(#ffffff, #050b1f);"));
        assert!(brand_css.contains("--brand-text: light-dark(#2456f0, #7d9fff);"));
    }
}
