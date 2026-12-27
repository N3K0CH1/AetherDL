// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Shared Slint UI module and visual rendering engines (`gpu_renderer`, `motion`,
//! `software_canvas`, `sparkline`, `i18n_sync`) compiled once and shared across
//! `aether-dl`, unit tests, and preview/showcase example binaries.

#![deny(clippy::significant_drop_in_scrutinee)]

slint::include_modules!();

pub mod gpu_renderer;
pub mod i18n_sync;
pub mod motion;
pub mod software_canvas;
pub mod sparkline;

#[cfg(test)]
mod theme_contrast_tests {
    fn srgb_luminance(hex: &str) -> f64 {
        let h = hex.trim_start_matches('#');
        let r = u8::from_str_radix(&h[0..2], 16).unwrap() as f64 / 255.0;
        let g = u8::from_str_radix(&h[2..4], 16).unwrap() as f64 / 255.0;
        let b = u8::from_str_radix(&h[4..6], 16).unwrap() as f64 / 255.0;
        let lin = |c: f64| {
            if c <= 0.03928 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
    }

    fn contrast_ratio(fg: &str, bg: &str) -> f64 {
        let l1 = srgb_luminance(fg);
        let l2 = srgb_luminance(bg);
        let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn porcelain_light_accents_and_dark_badges_meet_wcag_aa_contrast() {
        // Porcelain Light surfaces (card, base, segment_bg, pill_hover composite on #f6f4ee)
        let light_surfaces = ["#ffffff", "#f6f4ee", "#eae6dc", "#e2dfd7"];
        let light_accents = [
            ("prism_cyan_light", "#0c637a"),
            ("emerald_light", "#046c4e"),
            ("aurora_cyan_light", "#046c4e"),
            ("mint_cyan_light", "#0d6860"),
            ("mint_indigo_light", "#035e91"),
            ("indigo_light", "#4f46e5"),
            ("purple_light", "#6d28d9"),
            ("rose_light", "#be123c"),
            ("amber_light", "#92400e"),
            ("gold_highlight_light", "#a14a07"),
        ];
        for (name, fg) in light_accents {
            for bg in light_surfaces {
                let cr = contrast_ratio(fg, bg);
                assert!(
                    cr >= 4.5,
                    "WCAG AA failure for {name} ({fg}) on {bg}: {cr:.2}:1 < 4.5:1"
                );
            }
        }

        // Armed DangerButton gradient tops (#b91c1c dark / #be123c light) composited under
        // 12% white specular sheen must still pass WCAG AA (>= 4.5:1) against #ffffff label text.
        let blend_white = |hex: &str, alpha: f64| -> String {
            let h = hex.trim_start_matches('#');
            let r = u8::from_str_radix(&h[0..2], 16).unwrap() as f64;
            let g = u8::from_str_radix(&h[2..4], 16).unwrap() as f64;
            let b = u8::from_str_radix(&h[4..6], 16).unwrap() as f64;
            let mix = |c: f64| (c * (1.0 - alpha) + 255.0 * alpha).round() as u8;
            format!("#{:02x}{:02x}{:02x}", mix(r), mix(g), mix(b))
        };
        for (name, base) in [
            ("danger_armed_top_dark", "#b91c1c"),
            ("danger_armed_top_light", "#be123c"),
        ] {
            let with_sheen = blend_white(base, 0.12);
            let cr = contrast_ratio("#ffffff", &with_sheen);
            assert!(
                cr >= 4.5,
                "WCAG AA failure for #ffffff on {name} + 12% sheen ({with_sheen}): {cr:.2}:1 < 4.5:1"
            );
        }

        // Obsidian Dark badge foreground (#08090d) on all pastel accent fills
        let dark_badge_fills = [
            ("cyan", "#22d3ee"),
            ("emerald", "#34d399"),
            ("amber", "#f59e0b"),
            ("rose", "#fb7185"),
            ("purple", "#a78bfa"),
            ("pink", "#f45b84"),
            ("indigo", "#818cf8"),
            ("gold", "#f5b942"),
        ];
        for (name, bg) in dark_badge_fills {
            let cr = contrast_ratio("#08090d", bg);
            assert!(
                cr >= 4.5,
                "WCAG AA failure for dark badge-fg (#08090d) on {name} ({bg}): {cr:.2}:1 < 4.5:1"
            );
        }
    }
}
