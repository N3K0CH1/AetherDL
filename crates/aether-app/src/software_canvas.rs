// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! High-craft `tiny-skia` software fallback renderers for Aether Core, Velocity Waveform,
//! and Universe Constellation Star Map (used on software renderer / headless tests / Light tier).

#![allow(dead_code)]

use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use tiny_skia::{
    Color, GradientStop, LineCap, LineJoin, LinearGradient, Paint, PathBuilder, Pixmap, Point,
    RadialGradient, SpreadMode, Stroke, Transform,
};

use crate::motion::{VisualSceneState, adapt_rgb_for_light_mode};

fn f32_rgb(rgb: [f32; 3], alpha: f32) -> Color {
    Color::from_rgba(
        rgb[0].clamp(0.0, 1.0),
        rgb[1].clamp(0.0, 1.0),
        rgb[2].clamp(0.0, 1.0),
        alpha.clamp(0.0, 1.0),
    )
    .unwrap_or(Color::TRANSPARENT)
}

fn pixmap_to_image(pm: Pixmap) -> Image {
    let w = pm.width();
    let h = pm.height();
    let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(pm.data(), w, h);
    Image::from_rgba8_premultiplied(buf)
}

fn spectrum_rgb(accent_index: u32, dark: bool, high_contrast: bool) -> ([u8; 3], [u8; 3], [u8; 3]) {
    if high_contrast {
        return if dark {
            ([56, 189, 248], [96, 165, 250], [255, 255, 255])
        } else {
            ([3, 105, 161], [30, 58, 138], [0, 0, 0])
        };
    }
    match accent_index {
        // Aurora: emerald -> cyan -> indigo
        1 => {
            if dark {
                ([52, 211, 153], [34, 211, 238], [99, 102, 241])
            } else {
                ([5, 150, 105], [8, 145, 178], [79, 70, 229])
            }
        }
        // Ember: coral -> magenta -> amber-orange
        2 => {
            if dark {
                ([251, 113, 133], [232, 121, 249], [249, 115, 22])
            } else {
                ([225, 29, 72], [162, 28, 175], [194, 65, 12])
            }
        }
        // Mint: teal -> sky -> emerald
        3 => {
            if dark {
                ([45, 212, 191], [56, 189, 248], [52, 211, 153])
            } else {
                ([13, 148, 136], [2, 132, 199], [5, 150, 105])
            }
        }
        // Monochrome silver / slate
        4 => {
            if dark {
                ([226, 232, 240], [148, 163, 184], [203, 213, 225])
            } else {
                ([51, 65, 85], [71, 85, 105], [100, 116, 139])
            }
        }
        // Prism (default): cyan -> indigo -> orchid
        _ => {
            if dark {
                ([34, 211, 238], [99, 102, 241], [232, 121, 249])
            } else {
                ([8, 145, 178], [79, 70, 229], [192, 38, 211])
            }
        }
    }
}

fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    (a as f32 + (b as f32 - a as f32) * t.clamp(0.0, 1.0)).round() as u8
}

fn mix_rgb(a: [u8; 3], b: [u8; 3], t: f32) -> [u8; 3] {
    [
        lerp_u8(a[0], b[0], t),
        lerp_u8(a[1], b[1], t),
        lerp_u8(a[2], b[2], t),
    ]
}

/// Software-rendered Aether Core optical orb + 60-tick telemetry bezel + orbiting satellites.
pub fn render_core_software(scene: &VisualSceneState, size: u32) -> Image {
    let s = size.max(64);
    let Some(mut pm) = Pixmap::new(s, s) else {
        return Image::default();
    };
    let cx = s as f32 * 0.5;
    let cy = s as f32 * 0.5;
    let r = s as f32 * 0.29;
    let dark = scene.dark_mode;
    let hc = scene.high_contrast;
    let speed = scene.speed_norm;
    let gold = scene.record_flare.clamp(0.0, 1.0);
    let frost = scene.frost_amount.clamp(0.0, 1.0);
    let err = scene.error_blend.clamp(0.0, 1.0);

    // Mirror hectic Orb displacement & crimson warning palette in software fallback
    let (err_dx, err_dy) = if err > 0.005 && !hc && scene.error_agitation > 0.005 {
        let et = scene.time_secs;
        let jx = (et * 9.7).sin() * 0.42
            + (et * 17.3 + 1.4).sin() * 0.30
            + (et * 29.1 + 0.7).cos() * 0.16;
        let jy = (et * 11.3 + 0.5).cos() * 0.42
            + (et * 19.9 + 2.6).sin() * 0.30
            + (et * 31.7 + 1.9).sin() * 0.16;
        let amp = r * 0.235 * err * scene.error_agitation.clamp(0.0, 1.0);
        (jx * amp, -jy * amp)
    } else {
        (0.0, 0.0)
    };
    let orb_cx = cx + err_dx;
    let orb_cy = cy + err_dy;
    let bez_cx = cx + err_dx * 0.16;
    let bez_cy = cy + err_dy * 0.16;

    let (mut acc_a, mut acc_b, _acc_c) = spectrum_rgb(scene.accent_index, dark, hc);
    if scene.offline {
        acc_a = [148, 163, 184];
        acc_b = [217, 119, 6];
    } else if frost > 0.05 {
        acc_a = mix_rgb(acc_a, [186, 230, 253], frost * 0.75);
        acc_b = mix_rgb(acc_b, [125, 211, 252], frost * 0.70);
    }
    if err > 0.005 {
        if hc {
            if err > 0.5 {
                acc_a = if dark { [255, 86, 110] } else { [159, 18, 57] };
                acc_b = if dark { [225, 29, 72] } else { [136, 19, 55] };
            }
        } else {
            acc_a = mix_rgb(acc_a, [252, 72, 99], err * 0.88);
            acc_b = mix_rgb(acc_b, [225, 29, 72], err * 0.90);
        }
    }

    // 1. Soft optical caustic aura behind orb (skipped in AAA High Contrast)
    if !hc && let Some(bg_circle) = PathBuilder::from_circle(orb_cx, orb_cy, r * 1.72) {
        let c_mid = if gold > 0.15 {
            Color::from_rgba8(245, 185, 66, if dark { 76 } else { 54 })
        } else if dark {
            Color::from_rgba8(
                acc_b[0],
                acc_b[1],
                acc_b[2],
                (48.0 + 40.0 * speed.max(err * 0.8).min(1.0)) as u8,
            )
        } else {
            Color::from_rgba8(
                acc_a[0],
                acc_a[1],
                acc_a[2],
                (34.0 + 26.0 * speed.max(err * 0.8).min(1.0)) as u8,
            )
        };
        if let Some(shader) = RadialGradient::new(
            Point::from_xy(orb_cx, orb_cy),
            0.0,
            Point::from_xy(orb_cx, orb_cy),
            r * 1.72,
            vec![
                GradientStop::new(0.0, c_mid),
                GradientStop::new(
                    0.58,
                    Color::from_rgba8(acc_a[0], acc_a[1], acc_a[2], if dark { 24 } else { 18 }),
                ),
                GradientStop::new(1.0, Color::TRANSPARENT),
            ],
            SpreadMode::Pad,
            Transform::identity(),
        ) {
            let paint = Paint {
                shader,
                anti_alias: true,
                ..Paint::default()
            };
            pm.fill_path(
                &bg_circle,
                &paint,
                tiny_skia::FillRule::Winding,
                Transform::identity(),
                None,
            );
        }
    }

    // 2. Precision 60-tick graduated optical bezel
    let bezel_r = r * 1.34;
    for i in 0..60 {
        let ang = (i as f32 / 60.0) * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
        let major = i % 5 == 0;
        let len = if major { r * 0.11 } else { r * 0.055 };
        let r0 = bezel_r - len * 0.5;
        let r1 = bezel_r + len * 0.5;
        let mut pb = PathBuilder::new();
        pb.move_to(bez_cx + ang.cos() * r0, bez_cy + ang.sin() * r0);
        pb.line_to(bez_cx + ang.cos() * r1, bez_cy + ang.sin() * r1);
        if let Some(p) = pb.finish() {
            let mut paint = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            let alpha = if hc {
                if major { 215 } else { 110 }
            } else if major {
                90
            } else {
                42
            };
            paint.set_color(if dark {
                Color::from_rgba8(226, 232, 240, alpha)
            } else {
                Color::from_rgba8(30, 41, 59, alpha)
            });
            let stroke = Stroke {
                width: if major { 1.6 } else { 1.0 },
                ..Stroke::default()
            };
            pm.stroke_path(&p, &paint, &stroke, Transform::identity(), None);
        }
    }

    // 3. Velocity arc (or Capture Assistant sweep arc) on bezel
    let arc_frac = if scene.capture_active {
        scene.capture_progress.clamp(0.10, 0.98)
    } else {
        (0.14 + speed.min(1.0) * 0.80).clamp(0.08, 0.96)
    };
    let steps = 48;
    let start_ang = -std::f32::consts::FRAC_PI_2
        + if scene.capture_active {
            0.0
        } else {
            scene.time_secs * 0.35
        };
    let mut arc_pb = PathBuilder::new();
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let a = start_ang + t * arc_frac * std::f32::consts::TAU;
        let px = bez_cx + a.cos() * bezel_r;
        let py = bez_cy + a.sin() * bezel_r;
        if i == 0 {
            arc_pb.move_to(px, py);
        } else {
            arc_pb.line_to(px, py);
        }
    }
    if let Some(path) = arc_pb.finish() {
        let mut paint = Paint {
            anti_alias: true,
            ..Paint::default()
        };
        paint.set_color(if !hc && gold > 0.15 {
            Color::from_rgba8(245, 185, 66, 240)
        } else if hc && err > 0.5 {
            if dark {
                Color::from_rgba8(255, 86, 110, 255)
            } else {
                Color::from_rgba8(159, 18, 57, 255)
            }
        } else if scene.capture_active {
            if hc {
                if dark {
                    Color::from_rgba8(251, 191, 36, 255)
                } else {
                    Color::from_rgba8(146, 64, 14, 255)
                }
            } else {
                Color::from_rgba8(16, 185, 129, 235)
            }
        } else if dark {
            Color::from_rgba8(acc_a[0], acc_a[1], acc_a[2], 225)
        } else {
            Color::from_rgba8(acc_b[0], acc_b[1], acc_b[2], 225)
        });
        let stroke = Stroke {
            width: if hc { 3.2 } else { 2.6 },
            line_cap: LineCap::Round,
            ..Stroke::default()
        };
        pm.stroke_path(&path, &paint, &stroke, Transform::identity(), None);
    }

    // 3b. Failure Alert expanding crimson sonar pulse ring (mirrors GPU CORE_FS)
    if err > 0.05 && scene.error_agitation > 0.005 && !hc {
        let ef = (scene.time_secs * 1.25).fract();
        let sonar_r = r * (1.14 + ef * 0.72);
        if let Some(sonar) = PathBuilder::from_circle(bez_cx, bez_cy, sonar_r) {
            let mut paint = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            let sonar_a = ((1.0 - ef) * err * scene.error_agitation.clamp(0.0, 1.0) * 185.0) as u8;
            paint.set_color(Color::from_rgba8(252, 72, 99, sonar_a));
            let stroke = Stroke {
                width: 2.2,
                ..Stroke::default()
            };
            pm.stroke_path(&sonar, &paint, &stroke, Transform::identity(), None);
        }
    }

    // 4. Core glass-plasma sphere
    if let Some(orb) = PathBuilder::from_circle(orb_cx, orb_cy, r) {
        let (c0, c1, c2) = if !hc && gold > 0.25 {
            (
                Color::from_rgba8(255, 245, 200, 255),
                Color::from_rgba8(245, 185, 66, 245),
                Color::from_rgba8(146, 64, 14, 235),
            )
        } else if hc && scene.capture_active && err <= 0.5 {
            if dark {
                (
                    Color::from_rgba8(254, 243, 199, 255),
                    Color::from_rgba8(251, 191, 36, 255),
                    Color::from_rgba8(120, 53, 15, 255),
                )
            } else {
                (
                    Color::from_rgba8(255, 255, 255, 255),
                    Color::from_rgba8(180, 83, 9, 245),
                    Color::from_rgba8(120, 53, 15, 255),
                )
            }
        } else if dark {
            let hi = mix_rgb(acc_a, [255, 255, 255], 0.72);
            let deep = mix_rgb(acc_b, [12, 16, 30], 0.80);
            (
                Color::from_rgba8(hi[0], hi[1], hi[2], 255),
                Color::from_rgba8(acc_b[0], acc_b[1], acc_b[2], 245),
                Color::from_rgba8(deep[0], deep[1], deep[2], 248),
            )
        } else {
            (
                Color::from_rgba8(255, 255, 255, 248),
                Color::from_rgba8(acc_a[0], acc_a[1], acc_a[2], 220),
                Color::from_rgba8(acc_b[0], acc_b[1], acc_b[2], 235),
            )
        };
        if let Some(shader) = RadialGradient::new(
            Point::from_xy(orb_cx - r * 0.28, orb_cy - r * 0.30),
            0.0,
            Point::from_xy(orb_cx, orb_cy),
            r * 1.15,
            vec![
                GradientStop::new(0.0, c0),
                GradientStop::new(0.48, c1),
                GradientStop::new(1.0, c2),
            ],
            SpreadMode::Pad,
            Transform::identity(),
        ) {
            let paint = Paint {
                shader,
                anti_alias: true,
                ..Paint::default()
            };
            pm.fill_path(
                &orb,
                &paint,
                tiny_skia::FillRule::Winding,
                Transform::identity(),
                None,
            );
        }
        // Crisp Fresnel rim
        let mut rim_paint = Paint {
            anti_alias: true,
            ..Paint::default()
        };
        rim_paint.set_color(if hc {
            if dark { Color::WHITE } else { Color::BLACK }
        } else if dark {
            Color::from_rgba8(acc_a[0], acc_a[1], acc_a[2], 185)
        } else {
            Color::from_rgba8(255, 255, 255, 220)
        });
        let rim_stroke = Stroke {
            width: if hc { 2.4 } else { 2.0 },
            ..Stroke::default()
        };
        pm.stroke_path(&orb, &rim_paint, &rim_stroke, Transform::identity(), None);
    }

    // 5. Orbiting satellites with luminous filaments and status colors (GPU parity)
    let dark_f = if dark { 1.0 } else { 0.0 };
    for (idx, sat) in scene.satellites.iter().take(6).enumerate() {
        let ang = scene.time_secs * (0.9 + idx as f32 * 0.22) + sat.phase_offset;
        let orbit_rx = r * (1.42 + (idx % 2) as f32 * 0.20);
        let orbit_ry = orbit_rx * 0.48;
        let tilt = 0.42 * (idx as f32 - 1.5);
        let lx = ang.cos() * orbit_rx;
        let ly = ang.sin() * orbit_ry;
        let sx = cx + lx * tilt.cos() - ly * tilt.sin();
        let sy = cy + lx * tilt.sin() + ly * tilt.cos();
        let sr = (4.0 + sat.share * 6.5) * (s as f32 / 256.0);
        let sat_rgb = if sat.error {
            [0.984, 0.443, 0.522]
        } else if sat.seeding {
            [0.204, 0.827, 0.600]
        } else if sat.extracting {
            [0.663, 0.333, 0.969]
        } else {
            adapt_rgb_for_light_mode(sat.category_rgb, dark_f)
        };
        // Curved filament streak connecting satellite to core
        if !hc {
            let mx = (sx + orb_cx) * 0.5 + (orb_cy - sy) * 0.14;
            let my = (sy + orb_cy) * 0.5 + (sx - orb_cx) * 0.14;
            let mut fpb = PathBuilder::new();
            fpb.move_to(sx, sy);
            fpb.quad_to(mx, my, orb_cx, orb_cy);
            if let Some(fp) = fpb.finish() {
                let mut fp_paint = Paint {
                    anti_alias: true,
                    ..Paint::default()
                };
                fp_paint.set_color(f32_rgb(sat_rgb, if dark { 0.48 } else { 0.36 }));
                let fstroke = Stroke {
                    width: 1.4,
                    line_cap: LineCap::Round,
                    ..Stroke::default()
                };
                pm.stroke_path(&fp, &fp_paint, &fstroke, Transform::identity(), None);
            }
        }
        // Extracting unfolding violet-emerald halo ring
        if sat.extracting
            && let Some(ring) = PathBuilder::from_circle(sx, sy, sr * 1.85)
        {
            let mut rpaint = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            rpaint.set_color(f32_rgb([0.204, 0.827, 0.600], 0.80));
            let rstroke = Stroke {
                width: 1.5,
                ..Stroke::default()
            };
            pm.stroke_path(&ring, &rpaint, &rstroke, Transform::identity(), None);
        }
        if let Some(dot) = PathBuilder::from_circle(sx, sy, sr) {
            let mut paint = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            paint.set_color(f32_rgb(sat_rgb, 0.96));
            pm.fill_path(
                &dot,
                &paint,
                tiny_skia::FillRule::Winding,
                Transform::identity(),
                None,
            );
        }
    }

    pixmap_to_image(pm)
}

/// Software-rendered Universe Constellation Star Map (used on software renderer fallback).
pub fn render_starmap_software(scene: &VisualSceneState, width: u32, height: u32) -> Image {
    let w = width.max(128);
    let h = height.max(64);
    let Some(mut pm) = Pixmap::new(w, h) else {
        return Image::default();
    };
    let dark = scene.dark_mode;
    let hc = scene.high_contrast;

    // Background sky / celestial chart (flat AAA surface in High Contrast)
    if let Some(rect) = tiny_skia::Rect::from_xywh(0.0, 0.0, w as f32, h as f32) {
        let bg_rect = PathBuilder::from_rect(rect);
        if hc {
            let mut paint = Paint {
                anti_alias: false,
                ..Paint::default()
            };
            paint.set_color(if dark {
                Color::from_rgba8(0, 0, 0, 255)
            } else {
                Color::from_rgba8(255, 255, 255, 255)
            });
            pm.fill_path(
                &bg_rect,
                &paint,
                tiny_skia::FillRule::Winding,
                Transform::identity(),
                None,
            );
        } else if let Some(grad) = LinearGradient::new(
            Point::from_xy(0.0, 0.0),
            Point::from_xy(w as f32, h as f32),
            if dark {
                vec![
                    GradientStop::new(0.0, Color::from_rgba8(8, 10, 18, 255)),
                    GradientStop::new(0.5, Color::from_rgba8(13, 16, 30, 255)),
                    GradientStop::new(1.0, Color::from_rgba8(9, 11, 20, 255)),
                ]
            } else {
                vec![
                    GradientStop::new(0.0, Color::from_rgba8(248, 246, 240, 255)),
                    GradientStop::new(0.5, Color::from_rgba8(241, 238, 229, 255)),
                    GradientStop::new(1.0, Color::from_rgba8(246, 243, 236, 255)),
                ]
            },
            SpreadMode::Pad,
            Transform::identity(),
        ) {
            let paint = Paint {
                shader: grad,
                anti_alias: false,
                ..Paint::default()
            };
            pm.fill_path(
                &bg_rect,
                &paint,
                tiny_skia::FillRule::Winding,
                Transform::identity(),
                None,
            );
        }
    }

    // Constellation edges between stars in same cluster
    for i in 0..scene.stars.len() {
        for j in (i + 1)..scene.stars.len() {
            if scene.stars[i].cluster != scene.stars[j].cluster {
                continue;
            }
            let ax = scene.stars[i].x * w as f32;
            let ay = scene.stars[i].y * h as f32;
            let bx = scene.stars[j].x * w as f32;
            let by = scene.stars[j].y * h as f32;
            let dist = ((ax - bx).powi(2) + (ay - by).powi(2)).sqrt();
            if dist < w as f32 * 0.24 {
                let mut pb = PathBuilder::new();
                pb.move_to(ax, ay);
                pb.line_to(bx, by);
                if let Some(p) = pb.finish() {
                    let mut paint = Paint {
                        anti_alias: true,
                        ..Paint::default()
                    };
                    paint.set_color(if hc {
                        if dark {
                            Color::from_rgba8(255, 255, 255, 145)
                        } else {
                            Color::from_rgba8(0, 0, 0, 155)
                        }
                    } else if dark {
                        Color::from_rgba8(148, 163, 184, 38)
                    } else {
                        Color::from_rgba8(71, 85, 105, 42)
                    });
                    let stroke = Stroke {
                        width: if hc { 1.4 } else { 1.1 },
                        line_join: LineJoin::Round,
                        ..Stroke::default()
                    };
                    pm.stroke_path(&p, &paint, &stroke, Transform::identity(), None);
                }
            }
        }
    }

    // Stars with crisp 4-point diffraction needles (software fallback)
    for star in scene.stars.iter() {
        let sx = star.x * w as f32;
        let sy = star.y * h as f32;
        let base_r = (1.6 + star.size * 3.0) * (h as f32 / 256.0);
        let alpha = if star.dimmed {
            if hc { 0.35 } else { 0.22 }
        } else {
            1.0
        };
        let rgb = if hc {
            if star.is_record {
                if dark {
                    [1.0, 0.88, 0.25]
                } else {
                    [0.58, 0.34, 0.0]
                }
            } else if dark {
                [0.220, 0.741, 0.973]
            } else {
                [0.012, 0.412, 0.631]
            }
        } else if star.is_record {
            if dark {
                crate::motion::tokens::GOLD_DARK
            } else {
                crate::motion::tokens::GOLD_LIGHT
            }
        } else {
            adapt_rgb_for_light_mode(star.rgb, if dark { 1.0 } else { 0.0 })
        };
        if !hc && let Some(halo) = PathBuilder::from_circle(sx, sy, base_r * 2.1) {
            let mut paint = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            paint.set_color(f32_rgb(
                rgb,
                alpha * if star.highlighted { 0.36 } else { 0.16 },
            ));
            pm.fill_path(
                &halo,
                &paint,
                tiny_skia::FillRule::Winding,
                Transform::identity(),
                None,
            );
        }
        // Crisp 1px horizontal + vertical diffraction spikes
        let spike_len = base_r * if star.highlighted { 4.4 } else { 3.0 };
        let mut spb = PathBuilder::new();
        spb.move_to(sx - spike_len, sy);
        spb.line_to(sx + spike_len, sy);
        spb.move_to(sx, sy - spike_len);
        spb.line_to(sx, sy + spike_len);
        if let Some(sp) = spb.finish() {
            let mut paint = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            paint.set_color(f32_rgb(rgb, alpha * if hc { 0.95 } else { 0.65 }));
            let stroke = Stroke {
                width: if hc { 1.3 } else { 1.0 },
                line_cap: LineCap::Round,
                ..Stroke::default()
            };
            pm.stroke_path(&sp, &paint, &stroke, Transform::identity(), None);
        }
        if let Some(core) = PathBuilder::from_circle(sx, sy, base_r * if hc { 1.05 } else { 0.85 })
        {
            let mut paint = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            paint.set_color(if hc {
                if dark {
                    Color::from_rgba(1.0, 1.0, 1.0, alpha).unwrap_or(Color::WHITE)
                } else {
                    Color::from_rgba(0.0, 0.0, 0.0, alpha).unwrap_or(Color::BLACK)
                }
            } else if dark {
                Color::from_rgba(
                    (rgb[0] * 0.35 + 0.65).min(1.0),
                    (rgb[1] * 0.35 + 0.65).min(1.0),
                    (rgb[2] * 0.35 + 0.65).min(1.0),
                    alpha,
                )
                .unwrap_or(Color::WHITE)
            } else {
                f32_rgb(rgb, alpha)
            });
            pm.fill_path(
                &core,
                &paint,
                tiny_skia::FillRule::Winding,
                Transform::identity(),
                None,
            );
        }
    }

    // Anti-aliased rounded-rect alpha mask matching GPU `STARMAP_FS` (`Theme.radius-lg` = 20px,
    // inset 1px inside the GlassSurface border) so software-fallback Star Map corners never bleed.
    let corner_r = ((19.0_f32 / scene.starmap_logical_h.max(120.0)) * h as f32)
        .clamp(4.0, (h as f32 * 0.45).min(w as f32 * 0.45));
    let half_w = w as f32 * 0.5;
    let half_h = h as f32 * 0.5;
    let inner_x = (half_w - corner_r).max(0.0);
    let inner_y = (half_h - corner_r).max(0.0);
    let data = pm.data_mut();
    let max_cy = corner_r.ceil() as u32;
    let max_cx = corner_r.ceil() as u32;
    for y in 0..h {
        if y >= max_cy && y + max_cy < h {
            continue;
        }
        let dy = ((y as f32 + 0.5 - half_h).abs() - inner_y).max(0.0);
        for x in 0..w {
            if x >= max_cx && x + max_cx < w {
                continue;
            }
            let dx = ((x as f32 + 0.5 - half_w).abs() - inner_x).max(0.0);
            let dist = (dx * dx + dy * dy).sqrt() - corner_r;
            if dist >= 0.5 {
                let idx = ((y * w + x) * 4) as usize;
                data[idx] = 0;
                data[idx + 1] = 0;
                data[idx + 2] = 0;
                data[idx + 3] = 0;
            } else if dist > -0.5 {
                let cov = (0.5 - dist).clamp(0.0, 1.0);
                let idx = ((y * w + x) * 4) as usize;
                data[idx] = (data[idx] as f32 * cov).round() as u8;
                data[idx + 1] = (data[idx + 1] as f32 * cov).round() as u8;
                data[idx + 2] = (data[idx + 2] as f32 * cov).round() as u8;
                data[idx + 3] = (data[idx + 3] as f32 * cov).round() as u8;
            }
        }
    }

    pixmap_to_image(pm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::motion::{CoreSatellite, UniverseStar};
    use std::sync::Arc;

    #[test]
    fn render_core_software_renders_dark_light_hc_error_and_satellites() {
        let mut scene = VisualSceneState {
            speed_norm: 0.75,
            satellites: Arc::from(vec![
                CoreSatellite {
                    category_rgb: crate::motion::tokens::CAT_VIDEO_DARK,
                    share: 0.5,
                    progress: 0.4,
                    seeding: false,
                    extracting: false,
                    error: false,
                    phase_offset: 0.0,
                },
                CoreSatellite {
                    category_rgb: crate::motion::tokens::CAT_ARCHIVE_DARK,
                    share: 0.3,
                    progress: 0.9,
                    seeding: false,
                    extracting: true,
                    error: false,
                    phase_offset: 1.5,
                },
                CoreSatellite {
                    category_rgb: crate::motion::tokens::CAT_SOFTWARE_DARK,
                    share: 0.2,
                    progress: 1.0,
                    seeding: true,
                    extracting: false,
                    error: false,
                    phase_offset: 3.1,
                },
            ]),
            ..Default::default()
        };
        for (dark, hc, err) in [
            (true, false, 0.0),
            (false, false, 0.0),
            (true, true, 0.0),
            (true, false, 1.0),
        ] {
            scene.dark_mode = dark;
            scene.high_contrast = hc;
            scene.error_blend = err;
            scene.error_agitation = err;
            let img = render_core_software(&scene, 128);
            assert_eq!(img.size().width, 128);
            assert_eq!(img.size().height, 128);
            let buf = img.to_rgba8_premultiplied().expect("premultiplied RGBA8");
            let lit = buf.as_slice().iter().filter(|p| p.a > 10).count();
            assert!(
                lit > 1000,
                "core must draw visible pixels (dark={dark}, hc={hc}, err={err})"
            );
        }
    }

    #[test]
    fn render_starmap_software_renders_dark_and_porcelain_light_stars() {
        let mut scene = VisualSceneState {
            stars: Arc::from(vec![
                UniverseStar {
                    x: 0.25,
                    y: 0.40,
                    size: 0.85,
                    rgb: crate::motion::tokens::CAT_VIDEO_DARK,
                    cluster: 0,
                    highlighted: true,
                    dimmed: false,
                    is_record: true,
                },
                UniverseStar {
                    x: 0.42,
                    y: 0.55,
                    size: 0.50,
                    rgb: crate::motion::tokens::CAT_ARCHIVE_DARK,
                    cluster: 0,
                    highlighted: false,
                    dimmed: false,
                    is_record: false,
                },
            ]),
            ..Default::default()
        };
        for dark in [true, false] {
            scene.dark_mode = dark;
            let img = render_starmap_software(&scene, 320, 128);
            assert_eq!(img.size().width, 320);
            assert_eq!(img.size().height, 128);
            let buf = img.to_rgba8_premultiplied().expect("premultiplied RGBA8");
            assert_eq!(buf.as_slice().len(), 320 * 128);
            // Verify sky luminance matches dark vs porcelain light
            let avg_luma: f64 = buf
                .as_slice()
                .iter()
                .map(|p| (p.r as f64 + p.g as f64 + p.b as f64) / 3.0)
                .sum::<f64>()
                / (320.0 * 128.0);
            if dark {
                assert!(avg_luma < 60.0, "dark sky too bright: {avg_luma}");
            } else {
                assert!(avg_luma > 200.0, "light sky too dark: {avg_luma}");
            }
        }
    }
}
