// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! High-DPI anti-aliased Live Throughput sparkline renderer backed by `tiny-skia`.

use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use tiny_skia::{
    Color, GradientStop, LineCap, LineJoin, LinearGradient, Paint, PathBuilder, Pixmap, Point,
    SpreadMode, Stroke, Transform,
};

/// 2× HiDPI dimensions for the wide Downloads mission-control chart (~`640×128` logical px).
pub const SPARKLINE_WIDTH: u32 = 1280;
pub const SPARKLINE_HEIGHT: u32 = 256;
/// Fraction of the chart width faded to transparent on the left so the curve melts into the
/// header's big throughput readout.
const LEFT_FADE_FRACTION: f32 = 0.30;

fn sparkline_palette(
    accent_index: u32,
    dark_mode: bool,
    high_contrast: bool,
) -> ([u8; 3], [u8; 3], [u8; 3]) {
    if high_contrast {
        return if dark_mode {
            ([56, 189, 248], [147, 197, 253], [255, 255, 255])
        } else {
            ([3, 105, 161], [30, 58, 138], [0, 0, 0])
        };
    }
    match accent_index {
        1 => {
            if dark_mode {
                ([52, 211, 153], [34, 211, 238], [99, 102, 241])
            } else {
                ([5, 150, 105], [8, 145, 178], [79, 70, 229])
            }
        }
        2 => {
            if dark_mode {
                ([251, 113, 133], [232, 121, 249], [249, 115, 22])
            } else {
                ([225, 29, 72], [162, 28, 175], [194, 65, 12])
            }
        }
        3 => {
            if dark_mode {
                ([45, 212, 191], [56, 189, 248], [52, 211, 153])
            } else {
                ([13, 148, 136], [2, 132, 199], [5, 150, 105])
            }
        }
        4 => {
            if dark_mode {
                ([226, 232, 240], [148, 163, 184], [241, 245, 249])
            } else {
                ([51, 65, 85], [71, 85, 105], [30, 41, 59])
            }
        }
        _ => {
            if dark_mode {
                ([34, 211, 238], [167, 139, 250], [244, 114, 182])
            } else {
                ([14, 116, 144], [109, 40, 217], [190, 24, 93])
            }
        }
    }
}

/// Render the 60-sample live speed history into a crisp HiDPI `slint::Image`.
/// Passes `tiny_skia::Pixmap`'s premultiplied RGBA8 buffer straight into Slint without
/// un-premultiplying, eliminating per-frame float conversion across all pixels.
#[allow(dead_code)]
pub fn render_sparkline(samples: &[f64], dark_mode: bool, glow_strength: f32) -> Image {
    render_sparkline_styled(samples, dark_mode, glow_strength, 0, false)
}

/// Spectrum- and High-Contrast-aware variant of [`render_sparkline`].
pub fn render_sparkline_styled(
    samples: &[f64],
    dark_mode: bool,
    glow_strength: f32,
    accent_index: u32,
    high_contrast: bool,
) -> Image {
    let w: u32 = SPARKLINE_WIDTH;
    let h: u32 = SPARKLINE_HEIGHT;
    let mut pixmap = match Pixmap::new(w, h) {
        Some(p) => p,
        None => return Image::default(),
    };

    let pad_x = 10.0f32;
    let pad_top = 34.0f32;
    let pad_bot = 4.0f32;
    let plot_w = w as f32 - pad_x * 2.0;
    let plot_h = h as f32 - pad_top - pad_bot;

    // Draw subtle baseline
    {
        let mut pb = PathBuilder::new();
        pb.move_to(pad_x, h as f32 - pad_bot);
        pb.line_to(w as f32 - pad_x, h as f32 - pad_bot);
        if let Some(path) = pb.finish() {
            let mut paint = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            paint.set_color(if dark_mode {
                Color::from_rgba8(255, 255, 255, 14)
            } else {
                Color::from_rgba8(40, 28, 110, 18)
            });
            let stroke = Stroke {
                width: 1.5,
                ..Stroke::default()
            };
            pixmap.stroke_path(&path, &paint, &stroke, Transform::identity(), None);
        }
    }

    // Faint instrument grid (25 / 50 / 75 % of the plot height)
    for frac in [0.25f32, 0.5, 0.75] {
        let y = pad_top + plot_h * frac;
        let mut pb = PathBuilder::new();
        pb.move_to(pad_x, y);
        pb.line_to(w as f32 - pad_x, y);
        if let Some(path) = pb.finish() {
            let mut paint = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            paint.set_color(if dark_mode {
                Color::from_rgba8(255, 255, 255, 10)
            } else {
                Color::from_rgba8(40, 28, 110, 12)
            });
            let stroke = Stroke {
                width: 1.0,
                dash: tiny_skia::StrokeDash::new(vec![6.0, 8.0], 0.0),
                ..Stroke::default()
            };
            pixmap.stroke_path(&path, &paint, &stroke, Transform::identity(), None);
        }
    }

    let max_val = samples
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v > 0.0)
        .fold(0.0f64, f64::max);

    if samples.len() >= 2 && max_val > 0.0 {
        let count = samples.len();
        let step_x = plot_w / (count - 1) as f32;
        let pts: Vec<(f32, f32)> = samples
            .iter()
            .enumerate()
            .map(|(i, &v)| {
                let norm = (v.max(0.0) / max_val).clamp(0.0, 1.0) as f32;
                let x = pad_x + i as f32 * step_x;
                let y = pad_top + (1.0 - norm) * plot_h;
                (x, y)
            })
            .collect();

        // Fritsch-Carlson monotonic cubic Hermite spline (zero overshoot/ringing on spikes!)
        let n = pts.len();
        let mut deltas = vec![0.0f32; n - 1];
        for i in 0..(n - 1) {
            let dx = (pts[i + 1].0 - pts[i].0).max(1e-4);
            deltas[i] = (pts[i + 1].1 - pts[i].1) / dx;
        }
        let mut tangents = vec![0.0f32; n];
        tangents[0] = deltas[0];
        tangents[n - 1] = deltas[n - 2];
        for i in 1..(n - 1) {
            if deltas[i - 1] * deltas[i] <= 0.0 {
                tangents[i] = 0.0;
            } else {
                tangents[i] = 0.5 * (deltas[i - 1] + deltas[i]);
            }
        }
        for i in 0..(n - 1) {
            if deltas[i].abs() < 1e-6 {
                tangents[i] = 0.0;
                tangents[i + 1] = 0.0;
            } else {
                let a = tangents[i] / deltas[i];
                let b = tangents[i + 1] / deltas[i];
                let h_sq = a * a + b * b;
                if h_sq > 9.0 {
                    let tau = 3.0 / h_sq.sqrt();
                    tangents[i] = tau * a * deltas[i];
                    tangents[i + 1] = tau * b * deltas[i];
                }
            }
        }

        let mut line_pb = PathBuilder::new();
        let mut fill_pb = PathBuilder::new();
        line_pb.move_to(pts[0].0, pts[0].1);
        fill_pb.move_to(pts[0].0, h as f32 - pad_bot);
        fill_pb.line_to(pts[0].0, pts[0].1);

        for i in 0..(n - 1) {
            let p1 = pts[i];
            let p2 = pts[i + 1];
            let dx = p2.0 - p1.0;
            let c1x = p1.0 + dx / 3.0;
            let c1y = (p1.1 + tangents[i] * dx / 3.0).clamp(pad_top, h as f32 - pad_bot);
            let c2x = p2.0 - dx / 3.0;
            let c2y = (p2.1 - tangents[i + 1] * dx / 3.0).clamp(pad_top, h as f32 - pad_bot);

            line_pb.cubic_to(c1x, c1y, c2x, c2y, p2.0, p2.1);
            fill_pb.cubic_to(c1x, c1y, c2x, c2y, p2.0, p2.1);
        }

        let last = *pts.last().unwrap();
        fill_pb.line_to(last.0, h as f32 - pad_bot);
        fill_pb.close();

        let (rgb_a, rgb_b, rgb_c) = sparkline_palette(accent_index, dark_mode, high_contrast);
        let c_cyan = Color::from_rgba8(rgb_a[0], rgb_a[1], rgb_a[2], 255);
        let c_indigo = Color::from_rgba8(rgb_b[0], rgb_b[1], rgb_b[2], 255);
        let c_pink = Color::from_rgba8(rgb_c[0], rgb_c[1], rgb_c[2], 255);

        // Translucent area fill (honors dark/light RGB palette + High Contrast)
        if let Some(fill_path) = fill_pb.finish() {
            let fill_alpha = if high_contrast {
                if dark_mode { 64 } else { 42 }
            } else if dark_mode {
                92
            } else {
                58
            };
            let grad = LinearGradient::new(
                Point::from_xy(0.0, pad_top),
                Point::from_xy(0.0, h as f32 - pad_bot),
                vec![
                    GradientStop::new(
                        0.0,
                        Color::from_rgba8(rgb_b[0], rgb_b[1], rgb_b[2], fill_alpha),
                    ),
                    GradientStop::new(
                        0.5,
                        Color::from_rgba8(rgb_a[0], rgb_a[1], rgb_a[2], fill_alpha / 3),
                    ),
                    GradientStop::new(1.0, Color::from_rgba8(rgb_a[0], rgb_a[1], rgb_a[2], 0)),
                ],
                SpreadMode::Pad,
                Transform::identity(),
            );
            if let Some(shader) = grad {
                let paint = Paint {
                    shader,
                    anti_alias: true,
                    ..Paint::default()
                };
                pixmap.fill_path(
                    &fill_path,
                    &paint,
                    tiny_skia::FillRule::Winding,
                    Transform::identity(),
                    None,
                );
            }
        }

        // Glow under-stroke when glow enabled
        if let Some(line_path) = line_pb.finish() {
            if dark_mode && !high_contrast && glow_strength > 0.05 {
                let halo_alpha = (55.0 * glow_strength.min(1.6)) as u8;
                if let Some(glow_shader) = LinearGradient::new(
                    Point::from_xy(pad_x, 0.0),
                    Point::from_xy(w as f32 - pad_x, 0.0),
                    vec![
                        GradientStop::new(
                            0.0,
                            Color::from_rgba8(rgb_a[0], rgb_a[1], rgb_a[2], halo_alpha),
                        ),
                        GradientStop::new(
                            0.55,
                            Color::from_rgba8(rgb_b[0], rgb_b[1], rgb_b[2], halo_alpha),
                        ),
                        GradientStop::new(
                            1.0,
                            Color::from_rgba8(rgb_c[0], rgb_c[1], rgb_c[2], halo_alpha),
                        ),
                    ],
                    SpreadMode::Pad,
                    Transform::identity(),
                ) {
                    let paint = Paint {
                        shader: glow_shader,
                        anti_alias: true,
                        ..Paint::default()
                    };
                    let stroke = Stroke {
                        width: 14.0 * glow_strength.clamp(0.4, 1.5),
                        line_cap: LineCap::Round,
                        line_join: LineJoin::Round,
                        ..Stroke::default()
                    };
                    pixmap.stroke_path(&line_path, &paint, &stroke, Transform::identity(), None);
                }
            }

            // Main crisp gradient stroke
            if let Some(stroke_shader) = LinearGradient::new(
                Point::from_xy(pad_x, 0.0),
                Point::from_xy(w as f32 - pad_x, 0.0),
                vec![
                    GradientStop::new(0.0, c_cyan),
                    GradientStop::new(0.55, c_indigo),
                    GradientStop::new(1.0, c_pink),
                ],
                SpreadMode::Pad,
                Transform::identity(),
            ) {
                let paint = Paint {
                    shader: stroke_shader,
                    anti_alias: true,
                    ..Paint::default()
                };
                let stroke = Stroke {
                    width: if high_contrast { 5.5 } else { 4.5 },
                    line_cap: LineCap::Round,
                    line_join: LineJoin::Round,
                    ..Stroke::default()
                };
                pixmap.stroke_path(&line_path, &paint, &stroke, Transform::identity(), None);
            }
        }

        // Trailing active circular dot + halo (exact aspect ratio ensures a true circle)
        if dark_mode
            && !high_contrast
            && glow_strength > 0.05
            && let Some(halo) = PathBuilder::from_circle(last.0, last.1, 14.0)
        {
            let mut paint = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            paint.set_color(Color::from_rgba8(
                rgb_c[0],
                rgb_c[1],
                rgb_c[2],
                (80.0 * glow_strength.min(1.5)) as u8,
            ));
            pixmap.fill_path(
                &halo,
                &paint,
                tiny_skia::FillRule::Winding,
                Transform::identity(),
                None,
            );
        }
        if let Some(dot) = PathBuilder::from_circle(last.0, last.1, 6.0) {
            let mut paint = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            paint.set_color(c_pink);
            pixmap.fill_path(
                &dot,
                &paint,
                tiny_skia::FillRule::Winding,
                Transform::identity(),
                None,
            );
        }
    }

    // Left-edge alpha fade (premultiplied: scale all four channels by the same factor)
    let fade_px = ((w as f32) * LEFT_FADE_FRACTION).max(1.0);
    let stride = w as usize * 4;
    let data = pixmap.data_mut();
    for x in 0..(fade_px as usize).min(w as usize) {
        let t = x as f32 / fade_px;
        let f = t * t * (3.0 - 2.0 * t); // smoothstep
        for y in 0..h as usize {
            let i = y * stride + x * 4;
            for c in 0..4 {
                data[i + c] = (data[i + c] as f32 * f) as u8;
            }
        }
    }

    // Zero-conversion handoff of tiny-skia premultiplied RGBA8 pixels straight to Slint
    let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(pixmap.data(), w, h);
    Image::from_rgba8_premultiplied(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_sparkline_produces_non_empty_wide_premultiplied_rgba_with_faded_left_edge() {
        let samples = vec![
            0.0,
            120_000.0,
            850_000.0,
            2_400_000.0,
            5_100_000.0,
            4_200_000.0,
            6_800_000.0,
        ];

        for dark in [true, false] {
            let img = render_sparkline(&samples, dark, 1.0);
            let sz = img.size();
            assert_eq!(sz.width, SPARKLINE_WIDTH);
            assert_eq!(sz.height, SPARKLINE_HEIGHT);
            let buf = img
                .to_rgba8_premultiplied()
                .expect("sparkline must be premultiplied RGBA8 buffer");
            let non_transparent = buf.as_slice().iter().filter(|p| p.a > 0).count();
            assert!(
                non_transparent > 500,
                "expected drawn curve/fill pixels on dark={dark}, got {non_transparent}"
            );
            // The very first column is fully faded out so the curve melts into the readout.
            let w = SPARKLINE_WIDTH as usize;
            let first_col_alpha: u32 = (0..SPARKLINE_HEIGHT as usize)
                .map(|y| buf.as_slice()[y * w].a as u32)
                .sum();
            assert_eq!(first_col_alpha, 0, "left edge must be fully transparent");
        }
    }
}
