// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! High-DPI anti-aliased Live Throughput sparkline renderer backed by `tiny-skia`.

use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use tiny_skia::{
    Color, GradientStop, LineCap, LineJoin, LinearGradient, Paint, PathBuilder, Pixmap, Point,
    SpreadMode, Stroke, Transform,
};

/// Render the 60-sample live speed history into a crisp HiDPI `slint::Image`.
pub fn render_sparkline(
    samples: &[f64],
    dark_mode: bool,
    glow_strength: f32,
) -> Image {
    let w: u32 = 400;
    let h: u32 = 104;
    let mut pixmap = match Pixmap::new(w, h) {
        Some(p) => p,
        None => return Image::default(),
    };

    let pad_x = 8.0f32;
    let pad_top = 12.0f32;
    let pad_bot = 8.0f32;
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
                Color::from_rgba8(255, 255, 255, 22)
            } else {
                Color::from_rgba8(15, 23, 42, 24)
            });
            let stroke = Stroke {
                width: 1.5,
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

        // Smooth cubic Bezier path
        let mut line_pb = PathBuilder::new();
        let mut fill_pb = PathBuilder::new();
        line_pb.move_to(pts[0].0, pts[0].1);
        fill_pb.move_to(pts[0].0, h as f32 - pad_bot);
        fill_pb.line_to(pts[0].0, pts[0].1);

        for i in 0..pts.len() - 1 {
            let p0 = pts[i.saturating_sub(1)];
            let p1 = pts[i];
            let p2 = pts[i + 1];
            let p3 = pts[(i + 2).min(pts.len() - 1)];

            let c1x = p1.0 + (p2.0 - p0.0) / 6.0;
            let c1y = (p1.1 + (p2.1 - p0.1) / 6.0).clamp(pad_top, h as f32 - pad_bot);
            let c2x = p2.0 - (p3.0 - p1.0) / 6.0;
            let c2y = (p2.1 - (p3.1 - p1.1) / 6.0).clamp(pad_top, h as f32 - pad_bot);

            line_pb.cubic_to(c1x, c1y, c2x, c2y, p2.0, p2.1);
            fill_pb.cubic_to(c1x, c1y, c2x, c2y, p2.0, p2.1);
        }

        let last = *pts.last().unwrap();
        fill_pb.line_to(last.0, h as f32 - pad_bot);
        fill_pb.close();

        let (c_cyan, c_indigo, c_pink) = if dark_mode {
            (
                Color::from_rgba8(56, 189, 248, 255),
                Color::from_rgba8(129, 140, 248, 255),
                Color::from_rgba8(244, 114, 182, 255),
            )
        } else {
            (
                Color::from_rgba8(3, 105, 161, 255),
                Color::from_rgba8(67, 56, 202, 255),
                Color::from_rgba8(190, 24, 93, 255),
            )
        };

        // Translucent area fill
        if let Some(fill_path) = fill_pb.finish() {
            let fill_alpha = if dark_mode { 76 } else { 54 };
            let grad = LinearGradient::new(
                Point::from_xy(0.0, pad_top),
                Point::from_xy(0.0, h as f32 - pad_bot),
                vec![
                    GradientStop::new(
                        0.0,
                        Color::from_rgba8(56, 189, 248, fill_alpha),
                    ),
                    GradientStop::new(
                        0.55,
                        Color::from_rgba8(129, 140, 248, fill_alpha / 2),
                    ),
                    GradientStop::new(1.0, Color::from_rgba8(56, 189, 248, 0)),
                ],
                SpreadMode::Pad,
                Transform::identity(),
            );
            if let Some(shader) = grad {
                let mut paint = Paint {
                    shader,
                    anti_alias: true,
                    ..Paint::default()
                };
                paint.anti_alias = true;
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
            if glow_strength > 0.05 {
                let halo_alpha = (55.0 * glow_strength.min(1.6)) as u8;
                if let Some(glow_shader) = LinearGradient::new(
                    Point::from_xy(pad_x, 0.0),
                    Point::from_xy(w as f32 - pad_x, 0.0),
                    vec![
                        GradientStop::new(0.0, Color::from_rgba8(56, 189, 248, halo_alpha)),
                        GradientStop::new(0.55, Color::from_rgba8(129, 140, 248, halo_alpha)),
                        GradientStop::new(1.0, Color::from_rgba8(244, 114, 182, halo_alpha)),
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
                        width: 8.0 * glow_strength.clamp(0.4, 1.5),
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
                    width: 4.0,
                    line_cap: LineCap::Round,
                    line_join: LineJoin::Round,
                    ..Stroke::default()
                };
                pixmap.stroke_path(&line_path, &paint, &stroke, Transform::identity(), None);
            }
        }

        // Trailing active dot + halo
        if glow_strength > 0.05
            && let Some(halo) = PathBuilder::from_circle(last.0, last.1, 10.0)
        {
            let mut paint = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            paint.set_color(Color::from_rgba8(
                244,
                114,
                182,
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
        if let Some(dot) = PathBuilder::from_circle(last.0, last.1, 4.6) {
            let mut paint = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            paint.set_color(c_pink);
            pixmap.fill_path(&dot, &paint, tiny_skia::FillRule::Winding, Transform::identity(), None);
        }
    }

    // Un-premultiply RGBA8 for Slint SharedPixelBuffer
    let raw = pixmap.data();
    let (chunks, _) = raw.as_chunks::<4>();
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(w, h);
    let dst = buf.make_mut_slice();
    for (px, chunk) in dst.iter_mut().zip(chunks) {
        let a = chunk[3];
        if a == 0 {
            *px = Rgba8Pixel::new(0, 0, 0, 0);
        } else if a == 255 {
            *px = Rgba8Pixel::new(chunk[0], chunk[1], chunk[2], 255);
        } else {
            let af = a as f32 / 255.0;
            *px = Rgba8Pixel::new(
                ((chunk[0] as f32 / af).min(255.0)) as u8,
                ((chunk[1] as f32 / af).min(255.0)) as u8,
                ((chunk[2] as f32 / af).min(255.0)) as u8,
                a,
            );
        }
    }
    Image::from_rgba8(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_sparkline_produces_non_empty_400x104_rgba_on_dark_and_light_themes() {
        let samples = vec![
            0.0, 120_000.0, 850_000.0, 2_400_000.0, 5_100_000.0, 4_200_000.0, 6_800_000.0,
        ];

        for dark in [true, false] {
            let img = render_sparkline(&samples, dark, 1.0);
            let sz = img.size();
            assert_eq!(sz.width, 400);
            assert_eq!(sz.height, 104);
            let buf = img.to_rgba8().expect("sparkline must be RGBA8 buffer");
            let non_transparent = buf.as_slice().iter().filter(|p| p.a > 0).count();
            assert!(
                non_transparent > 500,
                "expected drawn curve/fill pixels on dark={dark}, got {non_transparent}"
            );
        }
    }
}
