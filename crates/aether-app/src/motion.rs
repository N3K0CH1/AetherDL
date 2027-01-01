// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Deterministic Rust spring physics, injectable animation clock, satellite telemetry,
//! Universe constellation state, and transient optical FX (warp-in, supernova arc,
//! Champagne Gold speed-record shockwave, paste portal, and magnetic cursor dust).

#![allow(dead_code)]

use std::sync::Arc;

pub mod tokens {
    include!(concat!(env!("OUT_DIR"), "/design_tokens.rs"));
}

/// Spring presets sourced directly from `tokens.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpringPreset {
    Snappy,
    Bouncy,
    Smooth,
    Heavy,
}

impl SpringPreset {
    pub fn params(self) -> (f32, f32, f32) {
        match self {
            Self::Snappy => tokens::SPRING_SNAPPY,
            Self::Bouncy => tokens::SPRING_BOUNCY,
            Self::Smooth => tokens::SPRING_SMOOTH,
            Self::Heavy => tokens::SPRING_HEAVY,
        }
    }
}

/// Critically/under-damped second-order spring integrated with clamped sub-steps for stability.
#[derive(Debug, Clone, Copy)]
pub struct Spring {
    pub value: f32,
    pub velocity: f32,
    pub target: f32,
    pub stiffness: f32,
    pub damping: f32,
    pub mass: f32,
}

impl Spring {
    pub fn new(initial: f32, preset: SpringPreset) -> Self {
        let (stiffness, damping, mass) = preset.params();
        Self {
            value: initial,
            velocity: 0.0,
            target: initial,
            stiffness,
            damping,
            mass,
        }
    }

    pub fn set_target(&mut self, target: f32) {
        self.target = target;
    }

    pub fn snap(&mut self, val: f32) {
        self.value = val;
        self.target = val;
        self.velocity = 0.0;
    }

    pub fn impulse(&mut self, dv: f32) {
        self.velocity += dv;
    }

    pub fn is_settled(&self) -> bool {
        (self.value - self.target).abs() < 0.0008 && self.velocity.abs() < 0.002
    }

    /// Advance spring by `dt` seconds using fixed <= 1/240s substeps so large frame drops never explode.
    pub fn step(&mut self, dt: f32) -> f32 {
        let clamped_dt = if dt.is_finite() {
            dt.clamp(0.0, 0.08)
        } else {
            0.0
        };
        if clamped_dt <= 0.0 || self.is_settled() {
            self.value = self.target;
            self.velocity = 0.0;
            return self.value;
        }
        let substeps = ((clamped_dt * 240.0).ceil() as u32).clamp(1, 20);
        let h = clamped_dt / substeps as f32;
        for _ in 0..substeps {
            let force = -self.stiffness * (self.value - self.target) - self.damping * self.velocity;
            let accel = force / self.mass;
            self.velocity += accel * h;
            self.value += self.velocity * h;
        }
        if self.is_settled() {
            self.value = self.target;
            self.velocity = 0.0;
        }
        self.value
    }
}

/// Active transfer mapped 1:1 to an orbiting satellite around the Aether Core.
#[derive(Debug, Clone, PartialEq)]
pub struct CoreSatellite {
    pub category_rgb: [f32; 3],
    pub share: f32,       // 0.05..1.0 share of total bandwidth
    pub progress: f32,    // 0..1
    pub seeding: bool,    // true = emerald outward particles
    pub extracting: bool, // true = violet-emerald unfold
    pub error: bool,      // true = coral flicker
    pub phase_offset: f32,
}

/// A single completed transfer rendered as a star in the Universe Constellation Star Map.
#[derive(Debug, Clone, PartialEq)]
pub struct UniverseStar {
    pub x: f32,    // normalized 0.05..0.95
    pub y: f32,    // normalized 0.10..0.90
    pub size: f32, // 0.3..1.0 (log bytes)
    pub rgb: [f32; 3],
    pub cluster: u32, // month/package cluster id for constellation lines
    pub highlighted: bool,
    pub dimmed: bool,
    pub is_record: bool,
}

/// Active transient GPU overlay effects (Layer 3 — short-lived <= 1.2s, click-through).
#[derive(Debug, Clone, Copy)]
pub struct OverlayFxState {
    /// Warp-in streak from omnibox `(x0, y0)` to target list slot `(x1, y1)` in normalized `[0,1]` window coords.
    pub warp_active: bool,
    pub warp_progress: f32, // 0..1
    pub warp_from: [f32; 2],
    pub warp_to: [f32; 2],
    pub warp_rgb: [f32; 3],

    /// Supernova completion orb flying along a curved Bezier path from row to Universe rail icon.
    pub supernova_active: bool,
    pub supernova_progress: f32, // 0..1
    pub supernova_from: [f32; 2],
    pub supernova_to: [f32; 2],
    pub supernova_rgb: [f32; 3],

    /// Champagne Gold speed-record / batch shockwave + 24 bokeh spark burst.
    pub record_burst_active: bool,
    pub record_burst_progress: f32, // 0..1
    pub record_burst_origin: [f32; 2],
    pub record_is_gold: bool,

    /// Circular paste portal ripple from paste origin.
    pub portal_active: bool,
    pub portal_progress: f32, // 0..1
    pub portal_origin: [f32; 2],

    /// Magnetic cursor field when dragging files over the window.
    pub magnetic_drag: f32, // 0..1
    pub cursor_norm: [f32; 2],
}

impl Default for OverlayFxState {
    fn default() -> Self {
        Self {
            warp_active: false,
            warp_progress: 0.0,
            warp_from: [0.5, 0.08],
            warp_to: [0.35, 0.42],
            warp_rgb: tokens::PRISM_CYAN_DARK,
            supernova_active: false,
            supernova_progress: 0.0,
            supernova_from: [0.55, 0.44],
            supernova_to: [0.032, 0.25],
            supernova_rgb: tokens::PRISM_CYAN_DARK,
            record_burst_active: false,
            record_burst_progress: 0.0,
            record_burst_origin: [0.16, 0.20],
            record_is_gold: true,
            portal_active: false,
            portal_progress: 0.0,
            portal_origin: [0.5, 0.45],
            magnetic_drag: 0.0,
            cursor_norm: [0.5, 0.5],
        }
    }
}

/// Complete visual frame state shared between the Rust controller, spring solver, and 3-layer GPU renderer.
#[derive(Debug, Clone)]
pub struct VisualSceneState {
    pub time_secs: f32,
    pub dark_mode: bool,
    pub high_contrast: bool,
    /// Accent palette index: 0=Prism, 1=Aurora, 2=Ember, 3=Mint, 4=Mono
    pub accent_index: u32,
    /// 0=Off, 1=Light, 2=Balanced, 3=Cinematic
    pub effects_tier: u32,
    /// Continuous atmosphere & halo multiplier (0.0=None, 0.45=Subtle, 1.0=Vivid, 1.35=Ultra)
    pub glow_scale: f32,
    pub focus_mode: bool,
    pub capture_active: bool,
    pub capture_progress: f32,
    pub paused_all: bool,
    pub offline: bool,
    pub active_downloads: u32,

    /// Spring-smoothed visual channels
    pub speed_norm: f32, // 0.0 (idle) .. 1.0 (fast ~150 MB/s) .. 1.35 (overdrive)
    pub peak_norm: f32,              // normalized personal record line on waveform
    pub record_flare: f32,           // 0..1 Champagne Gold flare on Core + atmosphere
    pub frost_amount: f32,           // 0..1 crystalline freeze tint when paused all
    pub focus_blend: f32,            // 0..1 Focus Mode zoom blend
    pub dark_blend: f32,             // 0..1 smooth Porcelain Light <-> Obsidian Dark GPU crossfade
    pub has_error: bool, // true when any download, grabber link, or error toast indicates failure
    pub error_blend: f32, // 0..1 smooth crimson failure tint & frantic Orb agitation
    pub error_agitation: f32, // 0..1 kinetic Orb darting amplitude (decays smoothly to 0 before idle-freeze)
    pub orb_center: [f32; 2], // live normalized [0..1] top-left UI center of the active Aether Core Orb
    pub starmap_active: bool, // true while Universe Star Map sky is open (keeps 60fps cosmos alive)
    pub starmap_aspect: f32, // logical display aspect ratio (width / height) of the Universe sky panel
    pub starmap_logical_h: f32, // live logical height (px) for exact corner radius SDF matching
    pub waveform_aspect: f32, // live logical aspect ratio (width / height) of the active waveform viewport
    pub starmap_cursor_uv: [f32; 2], // widget-local [0..1] cursor inside Star Map sky, or [-1, -1] when outside
    pub cursor_parallax: [f32; 2],   // -1..1 spring-damped cursor offset

    pub satellites: Arc<[CoreSatellite]>,
    pub speed_samples: [f32; 60], // fixed stack array (bytes/sec) — zero heap alloc at 60 Hz
    pub peak_speed_bps: f32,
    pub record_speed_bps: f32,
    pub stars: Arc<[UniverseStar]>,
    pub overlay: OverlayFxState,
}

impl Default for VisualSceneState {
    fn default() -> Self {
        Self {
            time_secs: 0.0,
            dark_mode: true,
            high_contrast: false,
            accent_index: 0,
            effects_tier: 3,
            glow_scale: 1.0,
            focus_mode: false,
            capture_active: false,
            capture_progress: 0.0,
            paused_all: false,
            offline: false,
            active_downloads: 0,
            speed_norm: 0.0,
            peak_norm: 0.85,
            record_flare: 0.0,
            frost_amount: 0.0,
            focus_blend: 0.0,
            dark_blend: 1.0,
            has_error: false,
            error_blend: 0.0,
            error_agitation: 0.0,
            orb_center: [0.135, 0.242],
            starmap_active: false,
            starmap_aspect: 4.96,
            starmap_logical_h: 236.0,
            waveform_aspect: 5.82,
            starmap_cursor_uv: [-1.0, -1.0],
            cursor_parallax: [0.0, 0.0],
            satellites: Arc::from([]),
            speed_samples: [0.0; 60],
            peak_speed_bps: 0.0,
            record_speed_bps: 0.0,
            stars: Arc::from([]),
            overlay: OverlayFxState::default(),
        }
    }
}

/// Maps a category key (`video`, `audio`, `archive`, ...) to its colorblind-safe RGB tuple
/// (Obsidian Dark luminous palette).
pub fn category_rgb(cat: &str) -> [f32; 3] {
    category_rgb_for_mode(cat, true)
}

/// Maps a category key to its exact `tokens.toml` RGB tuple for Dark or Porcelain Light mode.
pub fn category_rgb_for_mode(cat: &str, dark: bool) -> [f32; 3] {
    if dark {
        match cat {
            "video" => tokens::CAT_VIDEO_DARK,
            "audio" => tokens::CAT_AUDIO_DARK,
            "archive" => tokens::CAT_ARCHIVE_DARK,
            "software" => tokens::CAT_SOFTWARE_DARK,
            "document" => tokens::CAT_DOCUMENT_DARK,
            "image" => tokens::CAT_IMAGE_DARK,
            _ => tokens::CAT_OTHER_DARK,
        }
    } else {
        match cat {
            "video" => tokens::CAT_VIDEO_LIGHT,
            "audio" => tokens::CAT_AUDIO_LIGHT,
            "archive" => tokens::CAT_ARCHIVE_LIGHT,
            "software" => tokens::CAT_SOFTWARE_LIGHT,
            "document" => tokens::CAT_DOCUMENT_LIGHT,
            "image" => tokens::CAT_IMAGE_LIGHT,
            _ => tokens::CAT_OTHER_LIGHT,
        }
    }
}

/// Smoothly adapt an Obsidian-Dark category RGB toward its calibrated Porcelain-Light jewel-ink
/// counterpart according to `dark_blend` (`0.0` = Light, `1.0` = Dark).
pub fn adapt_rgb_for_light_mode(dark_rgb: [f32; 3], dark_blend: f32) -> [f32; 3] {
    let d = dark_blend.clamp(0.0, 1.0);
    if d >= 0.999 {
        return dark_rgb;
    }
    const PAIRS: [([f32; 3], [f32; 3]); 7] = [
        (tokens::CAT_VIDEO_DARK, tokens::CAT_VIDEO_LIGHT),
        (tokens::CAT_AUDIO_DARK, tokens::CAT_AUDIO_LIGHT),
        (tokens::CAT_ARCHIVE_DARK, tokens::CAT_ARCHIVE_LIGHT),
        (tokens::CAT_SOFTWARE_DARK, tokens::CAT_SOFTWARE_LIGHT),
        (tokens::CAT_DOCUMENT_DARK, tokens::CAT_DOCUMENT_LIGHT),
        (tokens::CAT_IMAGE_DARK, tokens::CAT_IMAGE_LIGHT),
        (tokens::CAT_OTHER_DARK, tokens::CAT_OTHER_LIGHT),
    ];
    let light_rgb = PAIRS
        .iter()
        .find(|(dk, _)| {
            (dk[0] - dark_rgb[0]).abs() < 0.015
                && (dk[1] - dark_rgb[1]).abs() < 0.015
                && (dk[2] - dark_rgb[2]).abs() < 0.015
        })
        .map(|(_, lt)| *lt)
        .unwrap_or([
            (dark_rgb[0] * 0.68).clamp(0.0, 1.0),
            (dark_rgb[1] * 0.68).clamp(0.0, 1.0),
            (dark_rgb[2] * 0.68).clamp(0.0, 1.0),
        ]);
    [
        light_rgb[0] + (dark_rgb[0] - light_rgb[0]) * d,
        light_rgb[1] + (dark_rgb[1] - light_rgb[1]) * d,
        light_rgb[2] + (dark_rgb[2] - light_rgb[2]) * d,
    ]
}

/// Pack an arbitrary-length `f64` or `f32` throughput history slice into the fixed 60-slot array.
pub fn pack_speed_samples_f64(src: &[f64]) -> [f32; 60] {
    let mut out = [0.0f32; 60];
    let n = src.len();
    if n == 0 {
        return out;
    }
    for (i, dst) in out.iter_mut().enumerate() {
        let idx = if n == 60 { i } else { (i * n) / 60 };
        let v = src[idx.min(n - 1)];
        *dst = if v.is_finite() && v > 0.0 {
            v as f32
        } else {
            0.0
        };
    }
    out
}

/// Duration (seconds) of the hectic Orb agitation/sonar burst after an error alert triggers.
pub const ERROR_AGITATION_BURST_SECS: f32 = 10.0;

/// Deterministic motion engine ticking all springs and short-lived FX with an injectable `dt`.
#[derive(Debug, Clone)]
pub struct MotionEngine {
    pub scene: VisualSceneState,
    speed_spring: Spring,
    record_spring: Spring,
    frost_spring: Spring,
    focus_spring: Spring,
    dark_spring: Spring,
    error_spring: Spring,
    cursor_x_spring: Spring,
    cursor_y_spring: Spring,
    drag_spring: Spring,
    idle_secs: f32,
    error_agitation_secs: f32,
    last_speed_bps: f32,
    scene_dirty: bool,
    cursor_in_window: bool,
    starmap_rect_norm: [f32; 4],
}

impl Default for MotionEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MotionEngine {
    pub fn new() -> Self {
        Self {
            scene: VisualSceneState::default(),
            speed_spring: Spring::new(0.0, SpringPreset::Smooth),
            record_spring: Spring::new(0.0, SpringPreset::Bouncy),
            frost_spring: Spring::new(0.0, SpringPreset::Smooth),
            focus_spring: Spring::new(0.0, SpringPreset::Heavy),
            dark_spring: Spring::new(1.0, SpringPreset::Smooth),
            error_spring: Spring::new(0.0, SpringPreset::Smooth),
            cursor_x_spring: Spring::new(0.0, SpringPreset::Smooth),
            cursor_y_spring: Spring::new(0.0, SpringPreset::Smooth),
            drag_spring: Spring::new(0.0, SpringPreset::Snappy),
            idle_secs: 0.0,
            error_agitation_secs: 0.0,
            last_speed_bps: 0.0,
            scene_dirty: false,
            cursor_in_window: false,
            starmap_rect_norm: [0.0, 0.0, 0.0, 0.0],
        }
    }

    /// Flag that static scene data (stars, satellites, HC alert, capture state, etc.) changed
    /// so at least one GPU/Software frame is rendered even when `effects_tier == 0` is idle-frozen.
    pub fn mark_scene_dirty(&mut self) {
        self.scene_dirty = true;
    }

    /// Consume and reset the static scene dirty flag.
    pub fn take_scene_dirty(&mut self) -> bool {
        std::mem::replace(&mut self.scene_dirty, false)
    }

    pub fn set_throughput_bps(&mut self, bps: f32, record_bps: f32) {
        self.last_speed_bps = bps.max(0.0);
        // Smooth logarithmic + linear velocity mapping:
        // 0 -> 0.0, 25 MB/s -> ~0.35, 100 MB/s -> ~0.78, 200+ MB/s -> ~1.15..1.35
        let mbs = self.last_speed_bps / (1024.0 * 1024.0);
        let norm = if mbs <= 0.01 {
            0.0
        } else {
            ((mbs / 145.0).powf(0.65)).clamp(0.06, 1.35)
        };
        self.speed_spring.set_target(norm);
        self.scene.record_speed_bps = record_bps.max(self.scene.record_speed_bps);
        if bps > 0.0 {
            self.idle_secs = 0.0;
        }
    }

    fn recompute_starmap_cursor(&mut self) {
        let [rx, ry, rw, rh] = self.starmap_rect_norm;
        if !self.cursor_in_window || rw <= 1e-4 || rh <= 1e-4 {
            self.scene.starmap_cursor_uv = [-1.0, -1.0];
            return;
        }
        let [cx, cy] = self.scene.overlay.cursor_norm;
        let lx = (cx - rx) / rw;
        let ly = (cy - ry) / rh;
        if (0.0..=1.0).contains(&lx) && (0.0..=1.0).contains(&ly) {
            self.scene.starmap_cursor_uv = [lx, ly];
        } else {
            self.scene.starmap_cursor_uv = [-1.0, -1.0];
        }
    }

    pub fn set_starmap_rect(&mut self, rect_norm: [f32; 4]) {
        self.starmap_rect_norm = rect_norm;
        self.recompute_starmap_cursor();
    }

    pub fn set_cursor(&mut self, nx: f32, ny: f32) {
        let cx = nx.clamp(0.0, 1.0);
        let cy = ny.clamp(0.0, 1.0);
        self.cursor_in_window = true;
        self.scene.overlay.cursor_norm = [cx, cy];
        self.cursor_x_spring.set_target((cx - 0.5) * 2.0);
        self.cursor_y_spring.set_target((cy - 0.5) * 2.0);
        self.recompute_starmap_cursor();
        self.idle_secs = 0.0;
    }

    pub fn set_cursor_left(&mut self) {
        self.cursor_in_window = false;
        self.scene.starmap_cursor_uv = [-1.0, -1.0];
    }

    pub fn set_dragging(&mut self, dragging: bool) {
        self.drag_spring
            .set_target(if dragging { 1.0 } else { 0.0 });
        if dragging {
            self.idle_secs = 0.0;
        }
    }

    pub fn set_paused_all(&mut self, paused: bool) {
        self.scene.paused_all = paused;
        self.frost_spring.set_target(if paused { 1.0 } else { 0.0 });
        self.idle_secs = 0.0;
    }

    pub fn set_focus_mode(&mut self, focus: bool) {
        self.scene.focus_mode = focus;
        self.focus_spring.set_target(if focus { 1.0 } else { 0.0 });
        self.idle_secs = 0.0;
    }

    /// Smoothly animate GPU shaders between Obsidian Dark (`true`) and Porcelain Light (`false`).
    pub fn set_dark_mode(&mut self, dark: bool) {
        if self.scene.dark_mode != dark {
            self.scene.dark_mode = dark;
            self.dark_spring.set_target(if dark { 1.0 } else { 0.0 });
            self.idle_secs = 0.0;
        }
    }

    /// Instantly snap dark/light blend (used for deterministic still captures & high contrast).
    pub fn snap_dark_mode(&mut self, dark: bool) {
        let v = if dark { 1.0 } else { 0.0 };
        if self.scene.dark_mode != dark || (self.scene.dark_blend - v).abs() > 1e-4 {
            self.scene_dirty = true;
        }
        self.scene.dark_mode = dark;
        self.scene.dark_blend = v;
        self.dark_spring.snap(v);
    }

    /// Update live normalized `[0..1]` geometric center of the active Aether Core Orb from Slint layout.
    pub fn set_orb_center(&mut self, center: [f32; 2]) {
        if center[0].is_finite() && center[1].is_finite() {
            let clamped = [center[0].clamp(0.01, 0.99), center[1].clamp(0.01, 0.99)];
            if (self.scene.orb_center[0] - clamped[0]).abs() > 1e-3
                || (self.scene.orb_center[1] - clamped[1]).abs() > 1e-3
            {
                self.scene_dirty = true;
            }
            self.scene.orb_center = clamped;
            if self.scene.overlay.record_burst_active {
                self.scene.overlay.record_burst_origin = clamped;
            }
        }
    }

    /// Smoothly transition the app theme & Orb into (or out of) the crimson failure alert state.
    pub fn set_error_alert(&mut self, active: bool) {
        if self.scene.has_error != active {
            self.scene.has_error = active;
            self.error_spring.set_target(if active { 1.0 } else { 0.0 });
            let allow_agitation =
                active && self.scene.effects_tier > 0 && !self.scene.high_contrast;
            self.error_agitation_secs = if allow_agitation {
                ERROR_AGITATION_BURST_SECS
            } else {
                0.0
            };
            if !allow_agitation {
                self.scene.error_agitation = 0.0;
            }
            self.idle_secs = 0.0;
        }
    }

    /// Re-trigger the bounded hectic Orb agitation burst when an additional failure arrives
    /// while `has_error` is already active.
    pub fn pulse_error_agitation(&mut self) {
        if self.scene.has_error && self.scene.effects_tier > 0 && !self.scene.high_contrast {
            self.error_agitation_secs = ERROR_AGITATION_BURST_SECS;
            self.idle_secs = 0.0;
        }
    }

    /// Instantly snap the crimson failure alert blend (used for deterministic still captures).
    pub fn snap_error_alert(&mut self, active: bool) {
        let v = if active { 1.0 } else { 0.0 };
        if self.scene.has_error != active || (self.scene.error_blend - v).abs() > 1e-4 {
            self.scene_dirty = true;
        }
        self.scene.has_error = active;
        self.scene.error_blend = v;
        let allow_agitation = active && self.scene.effects_tier > 0 && !self.scene.high_contrast;
        self.scene.error_agitation = if allow_agitation { v } else { 0.0 };
        self.error_spring.snap(v);
        if allow_agitation {
            self.error_agitation_secs = ERROR_AGITATION_BURST_SECS;
            self.idle_secs = 0.0;
        } else {
            self.error_agitation_secs = 0.0;
        }
    }

    pub fn set_starmap_view(&mut self, active: bool, aspect: f32) {
        self.set_starmap_view_with_height(active, aspect, self.scene.starmap_logical_h);
    }

    pub fn set_starmap_view_with_height(&mut self, active: bool, aspect: f32, logical_h: f32) {
        let next_aspect = if aspect.is_finite() && aspect > 0.5 {
            aspect.clamp(1.5, 10.0)
        } else {
            self.scene.starmap_aspect
        };
        let next_h = if logical_h.is_finite() && logical_h >= 100.0 {
            logical_h.clamp(120.0, 1200.0)
        } else {
            self.scene.starmap_logical_h
        };
        if self.scene.starmap_active != active
            || (self.scene.starmap_aspect - next_aspect).abs() > 1e-3
            || (self.scene.starmap_logical_h - next_h).abs() > 0.5
        {
            self.scene_dirty = true;
        }
        self.scene.starmap_active = active;
        self.scene.starmap_aspect = next_aspect;
        self.scene.starmap_logical_h = next_h;
        if active {
            self.idle_secs = 0.0;
        }
    }

    pub fn trigger_warp_in(&mut self, from: [f32; 2], to: [f32; 2], rgb: [f32; 3]) {
        if self.scene.effects_tier == 0 || self.scene.high_contrast {
            return;
        }
        self.scene.overlay.warp_active = true;
        self.scene.overlay.warp_progress = 0.0;
        self.scene.overlay.warp_from = from;
        self.scene.overlay.warp_to = to;
        self.scene.overlay.warp_rgb = rgb;
        self.idle_secs = 0.0;
    }

    pub fn trigger_supernova(&mut self, from: [f32; 2], to: [f32; 2], rgb: [f32; 3]) {
        if self.scene.effects_tier == 0 || self.scene.high_contrast {
            return;
        }
        self.scene.overlay.supernova_active = true;
        self.scene.overlay.supernova_progress = 0.0;
        self.scene.overlay.supernova_from = from;
        self.scene.overlay.supernova_to = to;
        self.scene.overlay.supernova_rgb = rgb;
        self.idle_secs = 0.0;
    }

    pub fn trigger_speed_record(&mut self, origin: [f32; 2]) {
        if self.scene.effects_tier == 0 || self.scene.high_contrast {
            return;
        }
        self.record_spring.snap(1.0);
        self.record_spring.set_target(0.0);
        self.record_spring.impulse(1.8);
        self.scene.overlay.record_burst_active = true;
        self.scene.overlay.record_burst_progress = 0.0;
        self.scene.overlay.record_burst_origin = origin;
        self.scene.overlay.record_is_gold = true;
        self.idle_secs = 0.0;
    }

    pub fn wake(&mut self) {
        self.idle_secs = 0.0;
    }

    pub fn trigger_paste_portal(&mut self, origin: [f32; 2]) {
        if self.scene.effects_tier == 0 || self.scene.high_contrast {
            return;
        }
        self.scene.overlay.portal_active = true;
        self.scene.overlay.portal_progress = 0.0;
        self.scene.overlay.portal_origin = origin;
        self.idle_secs = 0.0;
    }

    /// True while any visual spring is still converging toward its target.
    pub fn has_unsettled_springs(&self) -> bool {
        !(self.speed_spring.is_settled()
            && self.record_spring.is_settled()
            && self.frost_spring.is_settled()
            && self.focus_spring.is_settled()
            && self.dark_spring.is_settled()
            && self.error_spring.is_settled()
            && self.drag_spring.is_settled())
    }

    /// True if all transfers, springs, and transient FX have been idle > 3s (drops GPU to 0 FPS).
    /// Even when `effects_tier == 0` (Glow=None / High Contrast), redraws remain enabled while
    /// springs are still settling or active transfer telemetry is changing.
    pub fn is_idle_frozen(&self) -> bool {
        let springs_settled = !self.has_unsettled_springs();
        if self.scene.high_contrast {
            // High Contrast / Reduced Motion freezes shader clocks and transient FX completely:
            // park at 0 Hz as soon as springs settle (telemetry/UI changes still repaint on demand
            // via `scene_dirty`, `vis_changed`, and `wake_motion_timer()`).
            return springs_settled;
        }
        if self.scene.effects_tier == 0 {
            return springs_settled
                && self.scene.active_downloads == 0
                && !self.scene.capture_active;
        }
        let error_agitating =
            self.scene.has_error && self.error_agitation_secs > 0.0 && !self.scene.high_contrast;
        let any_fx = self.scene.overlay.warp_active
            || self.scene.overlay.supernova_active
            || self.scene.overlay.record_burst_active
            || self.scene.overlay.portal_active
            || self.scene.capture_active
            || self.scene.active_downloads > 0
            || self.scene.focus_mode
            || error_agitating
            || (self.scene.starmap_active && !self.scene.high_contrast);
        if any_fx {
            return false;
        }
        springs_settled && self.idle_secs > 3.0
    }

    /// Step all springs and transient FX deterministically by `dt` seconds.
    pub fn tick(&mut self, dt: f32) {
        let dt = dt.clamp(0.0, 0.08);
        self.scene.speed_norm = self.speed_spring.step(dt).max(0.0);
        let spring_flare = self.record_spring.step(dt).clamp(0.0, 1.35);
        self.scene.frost_amount = self.frost_spring.step(dt).clamp(0.0, 1.0);
        self.scene.focus_blend = self.focus_spring.step(dt).clamp(0.0, 1.0);
        self.scene.dark_blend = self.dark_spring.step(dt).clamp(0.0, 1.0);
        self.scene.error_blend = self.error_spring.step(dt).clamp(0.0, 1.0);
        self.scene.cursor_parallax = [
            self.cursor_x_spring.step(dt).clamp(-1.0, 1.0),
            self.cursor_y_spring.step(dt).clamp(-1.0, 1.0),
        ];
        self.scene.overlay.magnetic_drag = self.drag_spring.step(dt).clamp(0.0, 1.0);

        if self.scene.effects_tier == 0 || self.scene.high_contrast {
            self.error_agitation_secs = 0.0;
            self.scene.error_agitation = 0.0;
        } else {
            if self.error_agitation_secs > 0.0 {
                self.error_agitation_secs = (self.error_agitation_secs - dt).max(0.0);
            }
            self.scene.error_agitation =
                (self.error_agitation_secs / 1.2).clamp(0.0, 1.0) * self.scene.error_blend;
        }

        // Advance time faster when throughput is high (living kinetic feel) or failure alert is
        // actively agitating, without overwriting paused_all (0.12) or offline (0.25) slowdowns.
        let base_rate = if self.scene.paused_all {
            0.12
        } else if self.scene.offline {
            0.25
        } else {
            0.55 + self.scene.speed_norm * 1.45
        };
        let time_rate = if self.scene.error_blend > 0.005 && self.error_agitation_secs > 0.0 {
            base_rate.max(0.55 + self.scene.error_blend * 1.15)
        } else {
            base_rate
        };
        if !self.is_idle_frozen() && !self.scene.high_contrast {
            self.scene.time_secs += dt * time_rate;
        }

        // Advance short-lived overlay FX (all <= 1.2s per guardrails), or immediately clear
        // when Glow=None (`effects_tier == 0`) or High Contrast disables transient shaders.
        if self.scene.effects_tier == 0 || self.scene.high_contrast {
            self.scene.overlay.warp_active = false;
            self.scene.overlay.warp_progress = 0.0;
            self.scene.overlay.supernova_active = false;
            self.scene.overlay.supernova_progress = 0.0;
            self.scene.overlay.record_burst_active = false;
            self.scene.overlay.record_burst_progress = 0.0;
            self.scene.overlay.portal_active = false;
            self.scene.overlay.portal_progress = 0.0;
            self.scene.record_flare = 0.0;
        } else {
            if self.scene.overlay.warp_active {
                self.scene.overlay.warp_progress += dt / 0.55;
                if self.scene.overlay.warp_progress >= 1.0 {
                    self.scene.overlay.warp_active = false;
                    self.scene.overlay.warp_progress = 0.0;
                }
            }
            if self.scene.overlay.supernova_active {
                self.scene.overlay.supernova_progress += dt / 0.95;
                if self.scene.overlay.supernova_progress >= 1.0 {
                    self.scene.overlay.supernova_active = false;
                    self.scene.overlay.supernova_progress = 0.0;
                }
            }
            if self.scene.overlay.record_burst_active {
                self.scene.overlay.record_burst_progress += dt / 1.15;
                if self.scene.overlay.record_burst_progress >= 1.0 {
                    self.scene.overlay.record_burst_active = false;
                    self.scene.overlay.record_burst_progress = 0.0;
                }
            }
            if self.scene.overlay.portal_active {
                self.scene.overlay.portal_progress += dt / 0.65;
                if self.scene.overlay.portal_progress >= 1.0 {
                    self.scene.overlay.portal_active = false;
                    self.scene.overlay.portal_progress = 0.0;
                }
            }

            // Keep Aether Core molten Champagne Gold synchronized across the 1.15s shockwave
            let burst_flare = if self.scene.overlay.record_burst_active {
                let p = self.scene.overlay.record_burst_progress.clamp(0.0, 1.0);
                if p < 0.08 {
                    p / 0.08
                } else if p < 0.68 {
                    1.0
                } else {
                    (1.0 - (p - 0.68) / 0.32).clamp(0.0, 1.0)
                }
            } else {
                0.0
            };
            self.scene.record_flare = spring_flare.max(burst_flare).clamp(0.0, 1.35);
        }

        let error_agitating = self.scene.has_error && self.error_agitation_secs > 0.0;
        let starmap_animating = self.scene.starmap_active && !self.scene.high_contrast;
        if self.scene.active_downloads == 0
            && !self.scene.capture_active
            && !self.scene.focus_mode
            && !error_agitating
            && !starmap_animating
        {
            self.idle_secs += dt;
        } else {
            self.idle_secs = 0.0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spring_presets_settle_within_bounds_and_bouncy_overshoots() {
        let mut snappy = Spring::new(0.0, SpringPreset::Snappy);
        snappy.set_target(1.0);
        let mut max_snappy = 0.0f32;
        for _ in 0..90 {
            max_snappy = max_snappy.max(snappy.step(1.0 / 60.0));
        }
        assert!(
            snappy.is_settled(),
            "snappy spring should settle in <= 1.5s"
        );
        assert!(
            (0.99..1.18).contains(&max_snappy),
            "snappy overshoot {max_snappy}"
        );

        let mut bouncy = Spring::new(0.0, SpringPreset::Bouncy);
        bouncy.set_target(1.0);
        let mut max_bouncy = 0.0f32;
        for _ in 0..120 {
            max_bouncy = max_bouncy.max(bouncy.step(1.0 / 60.0));
        }
        assert!(bouncy.is_settled(), "bouncy spring should settle in <= 2s");
        assert!(
            (1.08..1.45).contains(&max_bouncy),
            "bouncy overshoot {max_bouncy}"
        );
    }

    #[test]
    fn motion_engine_freezes_when_idle_and_expires_fx_within_budget() {
        let mut eng = MotionEngine::new();
        eng.trigger_supernova([0.5, 0.5], [0.04, 0.25], tokens::PRISM_CYAN_DARK);
        eng.trigger_speed_record([0.16, 0.20]);
        assert!(!eng.is_idle_frozen());

        // At ~0.35s (peak shockwave expansion), gold core flare must still stay vivid (>= 0.9)
        for _ in 0..21 {
            eng.tick(1.0 / 60.0);
        }
        assert!(
            eng.scene.record_flare >= 0.9,
            "core gold flare decayed too fast ({}) while shockwave is expanding",
            eng.scene.record_flare
        );

        // After 1.25s total all transient particle bursts must be finished (<= 1.2s rule)
        for _ in 0..55 {
            eng.tick(1.0 / 60.0);
        }
        assert!(!eng.scene.overlay.supernova_active);
        assert!(!eng.scene.overlay.record_burst_active);

        // After another 4s idle, engine freezes to 0 FPS
        for _ in 0..240 {
            eng.tick(1.0 / 60.0);
        }
        assert!(
            eng.is_idle_frozen(),
            "idle engine must freeze for <0.5% CPU"
        );

        // Opening Universe Star Map wakes animation at 60fps; switching theme crossfades smoothly
        eng.set_starmap_view(true, 6.0);
        assert!(
            !eng.is_idle_frozen(),
            "active Universe Star Map should animate smoothly"
        );
        eng.set_dark_mode(false);
        for _ in 0..10 {
            eng.tick(1.0 / 60.0);
        }
        assert!(
            eng.scene.dark_blend > 0.05 && eng.scene.dark_blend < 0.95,
            "dark_blend should smoothly interpolate mid-transition (got {})",
            eng.scene.dark_blend
        );

        // Failure alert wakes engine for hectic Orb motion, ramps error_blend, and keeps orb_center locked
        eng.set_starmap_view(false, 6.0);
        eng.set_orb_center([0.135, 0.242]);
        assert_eq!(eng.scene.orb_center, [0.135, 0.242]);
        eng.set_error_alert(true);
        assert!(
            !eng.is_idle_frozen(),
            "failure alert must keep agitated Orb animated"
        );
        for _ in 0..45 {
            eng.tick(1.0 / 60.0);
        }
        assert!(
            eng.scene.error_blend > 0.95,
            "error_blend should converge smoothly toward 1.0 (got {})",
            eng.scene.error_blend
        );
    }

    #[test]
    fn motion_engine_preserves_paused_and_offline_time_rate_slowdowns() {
        let mut paused = MotionEngine::new();
        paused.set_paused_all(true);
        let t0 = paused.scene.time_secs;
        paused.tick(0.05);
        let dt_paused = paused.scene.time_secs - t0;
        assert!(
            (dt_paused - 0.05 * 0.12).abs() < 1e-4,
            "paused_all must advance at 0.12x rate, got {}",
            dt_paused / 0.05
        );

        let mut offline = MotionEngine::new();
        offline.scene.offline = true;
        let t1 = offline.scene.time_secs;
        offline.tick(0.05);
        let dt_offline = offline.scene.time_secs - t1;
        assert!(
            (dt_offline - 0.05 * 0.25).abs() < 1e-4,
            "offline must advance at 0.25x rate, got {}",
            dt_offline / 0.05
        );
    }

    #[test]
    fn motion_engine_error_agitation_settles_to_idle_freeze_while_keeping_crimson_tint() {
        let mut eng = MotionEngine::new();
        eng.set_error_alert(true);
        assert!(!eng.is_idle_frozen());

        // After 1s (60 frames), crimson blend and kinetic agitation are both active
        for _ in 0..60 {
            eng.tick(1.0 / 60.0);
        }
        assert!(
            eng.scene.error_agitation > 0.95,
            "error_agitation should reach ~1.0 during active burst (got {})",
            eng.scene.error_agitation
        );

        // Advance to ~9.4s (halfway through the 1.2s re-centering glide from 8.8s to 10.0s)
        for _ in 0..504 {
            eng.tick(1.0 / 60.0);
        }
        assert!(
            eng.scene.error_agitation > 0.20 && eng.scene.error_agitation < 0.80,
            "error_agitation should glide smoothly down to 0 before idle-freeze (got {})",
            eng.scene.error_agitation
        );
        assert!(
            (eng.scene.error_blend - 1.0).abs() < 1e-3,
            "error_blend must stay 1.0 during smooth re-centering (got {})",
            eng.scene.error_blend
        );

        // Simulate remaining time to 14s total (> 10s agitation burst + 3s idle grace)
        for _ in 0..276 {
            eng.tick(1.0 / 60.0);
        }
        assert!(
            (eng.scene.error_blend - 1.0).abs() < 1e-3,
            "persistent crimson error_blend must stay 1.0 while failure exists (got {})",
            eng.scene.error_blend
        );
        assert_eq!(
            eng.scene.error_agitation, 0.0,
            "error_agitation must reach 0.0 (Orb dead-center) before idle-freeze"
        );
        assert!(
            eng.is_idle_frozen(),
            "idle unretried failure must settle into 0 FPS idle-freeze after agitation burst"
        );

        // snap_error_alert(true) re-arms agitation burst immediately (for Shot 14 & showcase)
        eng.snap_error_alert(true);
        assert!((eng.scene.error_agitation - 1.0).abs() < 1e-6);
        assert!(!eng.is_idle_frozen());
    }

    #[test]
    fn motion_engine_effects_tier_zero_redraws_while_springs_settle() {
        let mut eng = MotionEngine::new();
        eng.scene.effects_tier = 0;
        assert!(
            eng.is_idle_frozen(),
            "settled idle tier-0 engine starts frozen"
        );

        // Theme crossfade spring wakes redraws even under effects_tier == 0
        eng.set_dark_mode(false);
        assert!(
            !eng.is_idle_frozen(),
            "effects_tier == 0 must allow redraws while springs are unsettled"
        );
        for _ in 0..180 {
            eng.tick(1.0 / 60.0);
        }
        assert!(
            eng.scene.dark_blend < 0.01,
            "dark_blend should finish converging to 0.0 (got {})",
            eng.scene.dark_blend
        );
        assert!(
            eng.is_idle_frozen(),
            "effects_tier == 0 must re-freeze once springs settle"
        );

        // Active transfer keeps tier-0 redraws awake for telemetry updates
        eng.scene.active_downloads = 1;
        assert!(!eng.is_idle_frozen());
        eng.scene.active_downloads = 0;
        assert!(eng.is_idle_frozen());
    }

    #[test]
    fn motion_engine_effects_tier_zero_suppresses_error_agitation_and_stays_centered() {
        // 1. Triggering error alert under Glow="none" (effects_tier == 0) must keep error_agitation == 0.0
        //    so the Core Orb never freezes off-center or with a frozen sonar ring.
        let mut eng = MotionEngine::new();
        eng.scene.effects_tier = 0;
        eng.set_error_alert(true);
        assert_eq!(eng.scene.error_agitation, 0.0);

        for _ in 0..180 {
            eng.tick(1.0 / 60.0);
            assert_eq!(
                eng.scene.error_agitation, 0.0,
                "error_agitation must stay 0.0 while effects_tier == 0"
            );
        }
        assert!(
            (eng.scene.error_blend - 1.0).abs() < 1e-2,
            "crimson error_blend should still converge to 1.0 (got {})",
            eng.scene.error_blend
        );
        assert!(
            eng.is_idle_frozen(),
            "tier-0 error state must settle cleanly into idle-freeze once error_spring settles"
        );

        // 2. Switching Glow to "none" mid-agitation must immediately clear agitation to 0.0.
        let mut mid = MotionEngine::new();
        mid.set_error_alert(true);
        for _ in 0..30 {
            mid.tick(1.0 / 60.0);
        }
        assert!(
            mid.scene.error_agitation > 0.5,
            "agitation should be active before disabling glow"
        );
        mid.scene.effects_tier = 0;
        mid.tick(1.0 / 60.0);
        assert_eq!(
            mid.scene.error_agitation, 0.0,
            "switching to effects_tier == 0 mid-agitation must immediately re-center the Core Orb"
        );
        mid.pulse_error_agitation();
        mid.tick(1.0 / 60.0);
        assert_eq!(mid.scene.error_agitation, 0.0);

        // 3. snap_error_alert under effects_tier == 0 or high_contrast keeps error_agitation == 0.0.
        mid.snap_error_alert(true);
        assert_eq!(mid.scene.error_blend, 1.0);
        assert_eq!(mid.scene.error_agitation, 0.0);
    }

    #[test]
    fn effects_tier_zero_tracks_scene_dirty_for_static_updates_while_staying_idle_frozen() {
        let mut eng = MotionEngine::new();
        eng.scene.effects_tier = 0;
        eng.scene.high_contrast = true;
        eng.snap_dark_mode(true);
        eng.snap_error_alert(false);
        let _ = eng.take_scene_dirty();
        assert!(eng.is_idle_frozen());
        assert!(!eng.take_scene_dirty());

        // HC failure snap must trigger a single-frame repaint without breaking idle-freeze.
        eng.snap_error_alert(true);
        assert!(eng.is_idle_frozen());
        assert!(eng.take_scene_dirty());
        assert!(!eng.take_scene_dirty());

        // Redundant snap with identical value must NOT keep dirtying idle frames.
        eng.snap_error_alert(true);
        assert!(!eng.take_scene_dirty());

        // Star Map view toggle / aspect resize and explicit mark_scene_dirty trigger one frame.
        eng.set_starmap_view(true, 4.2);
        assert!(eng.take_scene_dirty());
        assert!(!eng.take_scene_dirty());
        eng.mark_scene_dirty();
        assert!(eng.take_scene_dirty());
        assert!(!eng.take_scene_dirty());

        // Orb center shift (e.g. Inspector open or compact-hero toggle) must dirty one frame,
        // while sub-threshold noise must not wake idle frames.
        eng.set_orb_center([0.42, 0.28]);
        assert!(eng.take_scene_dirty());
        eng.set_orb_center([0.4202, 0.2801]);
        assert!(!eng.take_scene_dirty());
    }

    #[test]
    fn transient_overlay_fx_and_starmap_respect_effects_tier_zero_and_high_contrast() {
        let mut eng = MotionEngine::new();
        eng.scene.effects_tier = 0;
        eng.scene.high_contrast = false;
        eng.trigger_warp_in([0.1, 0.1], [0.5, 0.5], [1.0, 1.0, 1.0]);
        eng.trigger_supernova([0.2, 0.2], [0.6, 0.6], [1.0, 0.8, 0.2]);
        eng.trigger_speed_record([0.5, 0.5]);
        eng.trigger_paste_portal([0.3, 0.3]);
        assert!(!eng.scene.overlay.warp_active);
        assert!(!eng.scene.overlay.supernova_active);
        assert!(!eng.scene.overlay.record_burst_active);
        assert!(!eng.scene.overlay.portal_active);

        // Switching to high_contrast mid-burst immediately clears active transient FX & lets starmap idle
        eng.scene.effects_tier = 2;
        eng.trigger_speed_record([0.5, 0.5]);
        assert!(eng.scene.overlay.record_burst_active);
        eng.scene.high_contrast = true;
        eng.set_starmap_view(true, 4.0);
        for _ in 0..250 {
            eng.tick(0.02);
        }
        assert!(!eng.scene.overlay.record_burst_active);
        assert_eq!(eng.scene.record_flare, 0.0);
        assert!(
            eng.is_idle_frozen(),
            "starmap_active under high_contrast must settle into idle_frozen"
        );
    }

    #[test]
    fn high_contrast_parks_at_zero_hz_even_during_active_downloads_capture_and_focus_mode() {
        let mut eng = MotionEngine::new();
        eng.scene.high_contrast = true;
        eng.scene.effects_tier = 2;
        eng.scene.active_downloads = 4;
        eng.scene.capture_active = true;
        eng.scene.focus_mode = true;
        eng.snap_dark_mode(true);
        assert!(
            eng.is_idle_frozen(),
            "High Contrast with settled springs must park at 0 Hz even during active downloads/capture/focus"
        );

        // Unsettled spring temporarily wakes until settled, then immediately re-parks at 0 Hz.
        eng.set_dark_mode(false);
        assert!(!eng.is_idle_frozen());
        for _ in 0..180 {
            eng.tick(1.0 / 60.0);
        }
        assert!(eng.is_idle_frozen());
    }
}
