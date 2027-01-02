// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! 3-Layer OpenGL GPU Rendering Pipeline for Slint 1.19.1 (`i-slint-renderer-femtovg`):
//! - **Layer 1 (`BeforeRendering`)**: Full-window optical caustic atmosphere (Obsidian Studio dark
//!   with 1.5% film grain / Porcelain Paper sunlit prism caustics + watercolor wash in light).
//! - **Layer 2 (Offscreen GL FBOs → `BorrowedOpenGLTextureBuilder`)**: Zero-copy GPU `slint::Image`s
//!   for the raymarched **Aether Core + Satellites + Graduated Bezel**, **Velocity Waveform**, and
//!   **Universe Constellation Star Map** — participating natively in Slint layout, scroll-collapse,
//!   z-order, and `backdrop-blur` overlays.
//! - **Layer 3 (`AfterRendering`)**: Full-window transient GPU particle & FX overlay (warp-in comet
//!   streaks, completion supernova Bezier orb arc, Champagne Gold speed-record shockwave + bokeh
//!   sparks, paste portal ripple, magnetic cursor dust) + optional exact `glReadPixels` frame capture.

#![allow(dead_code)]

use std::ffi::CStr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use glow::HasContext;
use parking_lot::Mutex;
use slint::{
    BorrowedOpenGLTextureBuilder, BorrowedOpenGLTextureOrigin, GraphicsAPI, Image, RenderingState,
};
use tracing::{info, warn};

use crate::motion::{VisualSceneState, adapt_rgb_for_light_mode};

/// Callback invoked inside `AfterRendering` when a deterministic GPU frame capture is requested.
pub type FrameCaptureCallback = Box<dyn FnMut(u32, u32, Vec<u8>) + Send + 'static>;

/// Raw OpenGL texture descriptor `(tex_id, width, height)`.
pub type GpuTexDesc = (u32, u32, u32);

/// Callback invoked synchronously on the UI thread inside `RenderingTeardown`
/// BEFORE OpenGL FBO textures are deleted so Slint drops every borrowed texture handle first.
pub type GpuTeardownHook = Arc<dyn Fn() + Send + Sync + 'static>;

/// Callback invoked synchronously on the UI thread inside `RenderingSetup`
/// right AFTER new OpenGL FBO textures are created so `AppWindow` binds valid textures
/// before Frame 0 paints.
pub type GpuSetupHook = Arc<dyn Fn(GpuTexDesc, GpuTexDesc, GpuTexDesc) + Send + Sync + 'static>;

/// Shared state bridged between the UI/controller thread and the OpenGL rendering notifier.
/// Stores raw GL texture handles `(tex_id, width, height)` so this struct remains `Send + Sync`.
pub struct GpuSharedState {
    pub scene: VisualSceneState,
    pub renderer_name: String,
    pub core_tex: Option<(u32, u32, u32)>,
    pub waveform_tex: Option<(u32, u32, u32)>,
    pub starmap_tex: Option<(u32, u32, u32)>,
    /// OpenGL texture name currently bound to `AppWindow.starmap_image` on the Slint UI thread.
    /// Retired Star Map FBOs are never deleted while their texture matches this handle.
    pub bound_starmap_tex_id: u32,
    pub core_fbo_size: u32,
    /// Queried `GL_MAX_TEXTURE_SIZE` cap for this OpenGL context (defaults to 4096 before setup).
    pub max_texture_size: u32,
    /// Desired exact 1:1 physical pixel size `(width, height)` for the Universe Star Map FBO.
    pub starmap_desired_size: (u32, u32),
    /// Records a Star Map FBO size that failed allocation so `BeforeRendering` and the motion
    /// timer settle cleanly to `0 Hz` instead of spinning forever on unsupported dimensions.
    pub starmap_failed_size: Option<(u32, u32)>,
    pub render_starmap: bool,
    /// Monotonic counter incremented on every OpenGL `RenderingSetup` and `RenderingTeardown`
    /// so the UI thread always rebinds `BorrowedOpenGLTexture`s even if a recreated GL context
    /// reuses identical numeric texture IDs `(1, 2, 3)` while the window was hidden.
    pub gl_epoch: u64,
    pub active_gpu: bool,
    pub capture_next_frame: Option<FrameCaptureCallback>,
    pub frame_count: u64,
    pub on_teardown: Option<GpuTeardownHook>,
    pub on_setup: Option<GpuSetupHook>,
}

impl Default for GpuSharedState {
    fn default() -> Self {
        Self {
            scene: VisualSceneState::default(),
            renderer_name: String::new(),
            core_tex: None,
            waveform_tex: None,
            starmap_tex: None,
            bound_starmap_tex_id: 0,
            core_fbo_size: 512,
            max_texture_size: 4096,
            starmap_desired_size: (1463, 295),
            starmap_failed_size: None,
            render_starmap: false,
            gl_epoch: 0,
            active_gpu: false,
            capture_next_frame: None,
            frame_count: 0,
            on_teardown: None,
            on_setup: None,
        }
    }
}

impl GpuSharedState {
    /// Register synchronous UI-thread lifecycle hooks invoked inside `RenderingTeardown`
    /// (before `gl.delete_texture`) and `RenderingSetup` (right after FBO creation).
    pub fn set_lifecycle_hooks<FT, FS>(&mut self, on_teardown: FT, on_setup: FS)
    where
        FT: Fn() + Send + Sync + 'static,
        FS: Fn(GpuTexDesc, GpuTexDesc, GpuTexDesc) + Send + Sync + 'static,
    {
        self.on_teardown = Some(Arc::new(on_teardown));
        self.on_setup = Some(Arc::new(on_setup));
    }
}

/// Build a zero-copy Slint `Image` on the UI thread referencing an FBO texture owned by this window.
pub fn borrowed_gl_image(tex: (u32, u32, u32)) -> Option<Image> {
    let id = NonZeroU32::new(tex.0)?;
    let builder =
        unsafe { BorrowedOpenGLTextureBuilder::new_gl_2d_rgba_texture(id, [tex.1, tex.2].into()) }
            .origin(BorrowedOpenGLTextureOrigin::BottomLeft);
    Some(builder.build())
}

struct SavedGlState {
    draw_fbo: i32,
    read_fbo: i32,
    program: i32,
    vao: i32,
    viewport: [i32; 4],
    active_tex: i32,
    tex_2d: i32,
    blend: bool,
    scissor: bool,
    depth: bool,
    cull: bool,
    stencil: bool,
    blend_src_rgb: i32,
    blend_dst_rgb: i32,
    blend_src_a: i32,
    blend_dst_a: i32,
    blend_eq_rgb: i32,
    blend_eq_a: i32,
    clear_color: [f32; 4],
    color_mask: [bool; 4],
    pack_alignment: i32,
}

impl SavedGlState {
    unsafe fn capture(gl: &glow::Context) -> Self {
        unsafe {
            let mut viewport = [0i32; 4];
            gl.get_parameter_i32_slice(glow::VIEWPORT, &mut viewport);
            let mut clear_color = [0.0f32; 4];
            gl.get_parameter_f32_slice(glow::COLOR_CLEAR_VALUE, &mut clear_color);
            let color_mask = gl.get_parameter_bool_array::<4>(glow::COLOR_WRITEMASK);
            Self {
                draw_fbo: gl.get_parameter_i32(glow::DRAW_FRAMEBUFFER_BINDING),
                read_fbo: gl.get_parameter_i32(glow::READ_FRAMEBUFFER_BINDING),
                program: gl.get_parameter_i32(glow::CURRENT_PROGRAM),
                vao: gl.get_parameter_i32(glow::VERTEX_ARRAY_BINDING),
                viewport,
                active_tex: gl.get_parameter_i32(glow::ACTIVE_TEXTURE),
                tex_2d: gl.get_parameter_i32(glow::TEXTURE_BINDING_2D),
                blend: gl.is_enabled(glow::BLEND),
                scissor: gl.is_enabled(glow::SCISSOR_TEST),
                depth: gl.is_enabled(glow::DEPTH_TEST),
                cull: gl.is_enabled(glow::CULL_FACE),
                stencil: gl.is_enabled(glow::STENCIL_TEST),
                blend_src_rgb: gl.get_parameter_i32(glow::BLEND_SRC_RGB),
                blend_dst_rgb: gl.get_parameter_i32(glow::BLEND_DST_RGB),
                blend_src_a: gl.get_parameter_i32(glow::BLEND_SRC_ALPHA),
                blend_dst_a: gl.get_parameter_i32(glow::BLEND_DST_ALPHA),
                blend_eq_rgb: gl.get_parameter_i32(glow::BLEND_EQUATION_RGB),
                blend_eq_a: gl.get_parameter_i32(glow::BLEND_EQUATION_ALPHA),
                clear_color,
                color_mask,
                pack_alignment: gl.get_parameter_i32(glow::PACK_ALIGNMENT),
            }
        }
    }

    unsafe fn restore(&self, gl: &glow::Context) {
        unsafe {
            let draw_fbo = NonZeroU32::new(self.draw_fbo as u32).map(glow::NativeFramebuffer);
            let read_fbo = NonZeroU32::new(self.read_fbo as u32).map(glow::NativeFramebuffer);
            gl.bind_framebuffer(glow::DRAW_FRAMEBUFFER, draw_fbo);
            gl.bind_framebuffer(glow::READ_FRAMEBUFFER, read_fbo);
            gl.viewport(
                self.viewport[0],
                self.viewport[1],
                self.viewport[2],
                self.viewport[3],
            );
            let prog = NonZeroU32::new(self.program as u32).map(glow::NativeProgram);
            gl.use_program(prog);
            let vao = NonZeroU32::new(self.vao as u32).map(glow::NativeVertexArray);
            gl.bind_vertex_array(vao);
            gl.active_texture(self.active_tex as u32);
            let tex = NonZeroU32::new(self.tex_2d as u32).map(glow::NativeTexture);
            gl.bind_texture(glow::TEXTURE_2D, tex);
            if self.blend {
                gl.enable(glow::BLEND);
            } else {
                gl.disable(glow::BLEND);
            }
            if self.scissor {
                gl.enable(glow::SCISSOR_TEST);
            } else {
                gl.disable(glow::SCISSOR_TEST);
            }
            if self.depth {
                gl.enable(glow::DEPTH_TEST);
            } else {
                gl.disable(glow::DEPTH_TEST);
            }
            if self.cull {
                gl.enable(glow::CULL_FACE);
            } else {
                gl.disable(glow::CULL_FACE);
            }
            if self.stencil {
                gl.enable(glow::STENCIL_TEST);
            } else {
                gl.disable(glow::STENCIL_TEST);
            }
            gl.blend_func_separate(
                self.blend_src_rgb as u32,
                self.blend_dst_rgb as u32,
                self.blend_src_a as u32,
                self.blend_dst_a as u32,
            );
            gl.blend_equation_separate(self.blend_eq_rgb as u32, self.blend_eq_a as u32);
            gl.clear_color(
                self.clear_color[0],
                self.clear_color[1],
                self.clear_color[2],
                self.clear_color[3],
            );
            gl.color_mask(
                self.color_mask[0],
                self.color_mask[1],
                self.color_mask[2],
                self.color_mask[3],
            );
            gl.pixel_store_i32(glow::PACK_ALIGNMENT, self.pack_alignment);
        }
    }
}

struct OffscreenTarget {
    fbo: glow::Framebuffer,
    tex: glow::Texture,
    width: u32,
    height: u32,
}

impl OffscreenTarget {
    unsafe fn create(gl: &glow::Context, width: u32, height: u32) -> Result<Self, String> {
        unsafe {
            let tex = gl.create_texture().map_err(|e| format!("gl tex: {e}"))?;
            gl.bind_texture(glow::TEXTURE_2D, Some(tex));
            gl.tex_image_2d(
                glow::TEXTURE_2D,
                0,
                glow::RGBA8 as i32,
                width as i32,
                height as i32,
                0,
                glow::RGBA,
                glow::UNSIGNED_BYTE,
                glow::PixelUnpackData::Slice(None),
            );
            gl.tex_parameter_i32(
                glow::TEXTURE_2D,
                glow::TEXTURE_MIN_FILTER,
                glow::LINEAR as i32,
            );
            gl.tex_parameter_i32(
                glow::TEXTURE_2D,
                glow::TEXTURE_MAG_FILTER,
                glow::LINEAR as i32,
            );
            gl.tex_parameter_i32(
                glow::TEXTURE_2D,
                glow::TEXTURE_WRAP_S,
                glow::CLAMP_TO_EDGE as i32,
            );
            gl.tex_parameter_i32(
                glow::TEXTURE_2D,
                glow::TEXTURE_WRAP_T,
                glow::CLAMP_TO_EDGE as i32,
            );

            let fbo = match gl.create_framebuffer() {
                Ok(f) => f,
                Err(e) => {
                    gl.delete_texture(tex);
                    return Err(format!("gl fbo: {e}"));
                }
            };
            gl.bind_framebuffer(glow::FRAMEBUFFER, Some(fbo));
            gl.framebuffer_texture_2d(
                glow::FRAMEBUFFER,
                glow::COLOR_ATTACHMENT0,
                glow::TEXTURE_2D,
                Some(tex),
                0,
            );
            let status = gl.check_framebuffer_status(glow::FRAMEBUFFER);
            if status != glow::FRAMEBUFFER_COMPLETE {
                gl.bind_framebuffer(glow::FRAMEBUFFER, None);
                gl.delete_framebuffer(fbo);
                gl.delete_texture(tex);
                return Err(format!("Incomplete FBO status 0x{status:x}"));
            }
            // Immediately clear newly allocated FBO color attachment to transparent black so
            // it can never expose uninitialized VRAM garbage on any GPU driver, while preserving
            // caller scissor/color-mask/clear-color state and restoring framebuffer binding `0`.
            let prev_scissor = gl.is_enabled(glow::SCISSOR_TEST);
            let prev_color_mask = gl.get_parameter_bool_array::<4>(glow::COLOR_WRITEMASK);
            let mut prev_clear_color = [0.0f32; 4];
            gl.get_parameter_f32_slice(glow::COLOR_CLEAR_VALUE, &mut prev_clear_color);
            let mut prev_viewport = [0i32; 4];
            gl.get_parameter_i32_slice(glow::VIEWPORT, &mut prev_viewport);
            gl.viewport(0, 0, width as i32, height as i32);
            gl.disable(glow::SCISSOR_TEST);
            gl.color_mask(true, true, true, true);
            gl.clear_color(0.0, 0.0, 0.0, 0.0);
            gl.clear(glow::COLOR_BUFFER_BIT);
            gl.clear_color(
                prev_clear_color[0],
                prev_clear_color[1],
                prev_clear_color[2],
                prev_clear_color[3],
            );
            gl.color_mask(
                prev_color_mask[0],
                prev_color_mask[1],
                prev_color_mask[2],
                prev_color_mask[3],
            );
            if prev_scissor {
                gl.enable(glow::SCISSOR_TEST);
            }
            gl.viewport(
                prev_viewport[0],
                prev_viewport[1],
                prev_viewport[2],
                prev_viewport[3],
            );
            gl.bind_framebuffer(glow::FRAMEBUFFER, None);
            Ok(Self {
                fbo,
                tex,
                width,
                height,
            })
        }
    }

    fn tex_descriptor(&self) -> (u32, u32, u32) {
        (self.tex.0.get(), self.width, self.height)
    }

    unsafe fn destroy(self, gl: &glow::Context) {
        unsafe {
            gl.delete_framebuffer(self.fbo);
            gl.delete_texture(self.tex);
        }
    }
}

struct AtmoUniforms {
    u_res: Option<glow::UniformLocation>,
    u_time: Option<glow::UniformLocation>,
    u_speed: Option<glow::UniformLocation>,
    u_dark: Option<glow::UniformLocation>,
    u_record: Option<glow::UniformLocation>,
    u_frost: Option<glow::UniformLocation>,
    u_focus: Option<glow::UniformLocation>,
    u_error: Option<glow::UniformLocation>,
    u_orb_center: Option<glow::UniformLocation>,
    u_parallax: Option<glow::UniformLocation>,
    u_mouse: Option<glow::UniformLocation>,
    u_accent: Option<glow::UniformLocation>,
    u_glow: Option<glow::UniformLocation>,
}

impl AtmoUniforms {
    unsafe fn lookup(gl: &glow::Context, p: glow::Program) -> Self {
        unsafe {
            Self {
                u_res: gl.get_uniform_location(p, "u_res"),
                u_time: gl.get_uniform_location(p, "u_time"),
                u_speed: gl.get_uniform_location(p, "u_speed"),
                u_dark: gl.get_uniform_location(p, "u_dark"),
                u_record: gl.get_uniform_location(p, "u_record"),
                u_frost: gl.get_uniform_location(p, "u_frost"),
                u_focus: gl.get_uniform_location(p, "u_focus"),
                u_error: gl.get_uniform_location(p, "u_error"),
                u_orb_center: gl.get_uniform_location(p, "u_orb_center"),
                u_parallax: gl.get_uniform_location(p, "u_parallax"),
                u_mouse: gl.get_uniform_location(p, "u_mouse"),
                u_accent: gl.get_uniform_location(p, "u_accent"),
                u_glow: gl.get_uniform_location(p, "u_glow"),
            }
        }
    }
}

struct CoreUniforms {
    u_time: Option<glow::UniformLocation>,
    u_speed: Option<glow::UniformLocation>,
    u_dark: Option<glow::UniformLocation>,
    u_hc: Option<glow::UniformLocation>,
    u_record: Option<glow::UniformLocation>,
    u_frost: Option<glow::UniformLocation>,
    u_capture: Option<glow::UniformLocation>,
    u_capture_prog: Option<glow::UniformLocation>,
    u_offline: Option<glow::UniformLocation>,
    u_error: Option<glow::UniformLocation>,
    u_error_agitation: Option<glow::UniformLocation>,
    u_accent: Option<glow::UniformLocation>,
    u_sat_count: Option<glow::UniformLocation>,
    u_sat_pos: Option<glow::UniformLocation>,
    u_sat_col: Option<glow::UniformLocation>,
}

impl CoreUniforms {
    unsafe fn lookup(gl: &glow::Context, p: glow::Program) -> Self {
        unsafe {
            Self {
                u_time: gl.get_uniform_location(p, "u_time"),
                u_speed: gl.get_uniform_location(p, "u_speed"),
                u_dark: gl.get_uniform_location(p, "u_dark"),
                u_hc: gl.get_uniform_location(p, "u_hc"),
                u_record: gl.get_uniform_location(p, "u_record"),
                u_frost: gl.get_uniform_location(p, "u_frost"),
                u_capture: gl.get_uniform_location(p, "u_capture"),
                u_capture_prog: gl.get_uniform_location(p, "u_capture_prog"),
                u_offline: gl.get_uniform_location(p, "u_offline"),
                u_error: gl.get_uniform_location(p, "u_error"),
                u_error_agitation: gl.get_uniform_location(p, "u_error_agitation"),
                u_accent: gl.get_uniform_location(p, "u_accent"),
                u_sat_count: gl.get_uniform_location(p, "u_sat_count"),
                u_sat_pos: gl.get_uniform_location(p, "u_sat_pos"),
                u_sat_col: gl.get_uniform_location(p, "u_sat_col"),
            }
        }
    }
}

struct WaveformUniforms {
    u_time: Option<glow::UniformLocation>,
    u_dark: Option<glow::UniformLocation>,
    u_hc: Option<glow::UniformLocation>,
    u_aspect: Option<glow::UniformLocation>,
    u_record: Option<glow::UniformLocation>,
    u_error: Option<glow::UniformLocation>,
    u_accent: Option<glow::UniformLocation>,
    u_peak_norm: Option<glow::UniformLocation>,
    u_samples: Option<glow::UniformLocation>,
}

impl WaveformUniforms {
    unsafe fn lookup(gl: &glow::Context, p: glow::Program) -> Self {
        unsafe {
            Self {
                u_time: gl.get_uniform_location(p, "u_time"),
                u_dark: gl.get_uniform_location(p, "u_dark"),
                u_hc: gl.get_uniform_location(p, "u_hc"),
                u_aspect: gl.get_uniform_location(p, "u_aspect"),
                u_record: gl.get_uniform_location(p, "u_record"),
                u_error: gl.get_uniform_location(p, "u_error"),
                u_accent: gl.get_uniform_location(p, "u_accent"),
                u_peak_norm: gl.get_uniform_location(p, "u_peak_norm"),
                u_samples: gl.get_uniform_location(p, "u_samples"),
            }
        }
    }
}

struct StarmapUniforms {
    u_res: Option<glow::UniformLocation>,
    u_aspect: Option<glow::UniformLocation>,
    u_corner_frac: Option<glow::UniformLocation>,
    u_time: Option<glow::UniformLocation>,
    u_dark: Option<glow::UniformLocation>,
    u_hc: Option<glow::UniformLocation>,
    u_accent: Option<glow::UniformLocation>,
    u_speed: Option<glow::UniformLocation>,
    u_record: Option<glow::UniformLocation>,
    u_error: Option<glow::UniformLocation>,
    u_frost: Option<glow::UniformLocation>,
    u_capture: Option<glow::UniformLocation>,
    u_parallax: Option<glow::UniformLocation>,
    u_cursor: Option<glow::UniformLocation>,
    u_star_count: Option<glow::UniformLocation>,
    u_star_pos: Option<glow::UniformLocation>,
    u_star_col: Option<glow::UniformLocation>,
}

impl StarmapUniforms {
    unsafe fn lookup(gl: &glow::Context, p: glow::Program) -> Self {
        unsafe {
            Self {
                u_res: gl.get_uniform_location(p, "u_res"),
                u_aspect: gl.get_uniform_location(p, "u_aspect"),
                u_corner_frac: gl.get_uniform_location(p, "u_corner_frac"),
                u_time: gl.get_uniform_location(p, "u_time"),
                u_dark: gl.get_uniform_location(p, "u_dark"),
                u_hc: gl.get_uniform_location(p, "u_hc"),
                u_accent: gl.get_uniform_location(p, "u_accent"),
                u_speed: gl.get_uniform_location(p, "u_speed"),
                u_record: gl.get_uniform_location(p, "u_record"),
                u_error: gl.get_uniform_location(p, "u_error"),
                u_frost: gl.get_uniform_location(p, "u_frost"),
                u_capture: gl.get_uniform_location(p, "u_capture"),
                u_parallax: gl.get_uniform_location(p, "u_parallax"),
                u_cursor: gl.get_uniform_location(p, "u_cursor"),
                u_star_count: gl.get_uniform_location(p, "u_star_count"),
                u_star_pos: gl.get_uniform_location(p, "u_star_pos"),
                u_star_col: gl.get_uniform_location(p, "u_star_col"),
            }
        }
    }
}

struct OverlayUniforms {
    u_res: Option<glow::UniformLocation>,
    u_time: Option<glow::UniformLocation>,
    u_dark: Option<glow::UniformLocation>,
    u_warp_p: Option<glow::UniformLocation>,
    u_warp_from: Option<glow::UniformLocation>,
    u_warp_to: Option<glow::UniformLocation>,
    u_warp_rgb: Option<glow::UniformLocation>,
    u_sup_p: Option<glow::UniformLocation>,
    u_sup_from: Option<glow::UniformLocation>,
    u_sup_to: Option<glow::UniformLocation>,
    u_sup_rgb: Option<glow::UniformLocation>,
    u_rec_p: Option<glow::UniformLocation>,
    u_rec_origin: Option<glow::UniformLocation>,
    u_port_p: Option<glow::UniformLocation>,
    u_port_origin: Option<glow::UniformLocation>,
    u_drag: Option<glow::UniformLocation>,
    u_cursor: Option<glow::UniformLocation>,
}

impl OverlayUniforms {
    unsafe fn lookup(gl: &glow::Context, p: glow::Program) -> Self {
        unsafe {
            Self {
                u_res: gl.get_uniform_location(p, "u_res"),
                u_time: gl.get_uniform_location(p, "u_time"),
                u_dark: gl.get_uniform_location(p, "u_dark"),
                u_warp_p: gl.get_uniform_location(p, "u_warp_p"),
                u_warp_from: gl.get_uniform_location(p, "u_warp_from"),
                u_warp_to: gl.get_uniform_location(p, "u_warp_to"),
                u_warp_rgb: gl.get_uniform_location(p, "u_warp_rgb"),
                u_sup_p: gl.get_uniform_location(p, "u_sup_p"),
                u_sup_from: gl.get_uniform_location(p, "u_sup_from"),
                u_sup_to: gl.get_uniform_location(p, "u_sup_to"),
                u_sup_rgb: gl.get_uniform_location(p, "u_sup_rgb"),
                u_rec_p: gl.get_uniform_location(p, "u_rec_p"),
                u_rec_origin: gl.get_uniform_location(p, "u_rec_origin"),
                u_port_p: gl.get_uniform_location(p, "u_port_p"),
                u_port_origin: gl.get_uniform_location(p, "u_port_origin"),
                u_drag: gl.get_uniform_location(p, "u_drag"),
                u_cursor: gl.get_uniform_location(p, "u_cursor"),
            }
        }
    }
}

struct GlResources {
    gl: glow::Context,
    vao: glow::VertexArray,
    prog_atmosphere: glow::Program,
    prog_core: glow::Program,
    prog_waveform: glow::Program,
    prog_starmap: glow::Program,
    prog_overlay: glow::Program,
    u_atmo: AtmoUniforms,
    u_core: CoreUniforms,
    u_wave: WaveformUniforms,
    u_star: StarmapUniforms,
    u_overlay: OverlayUniforms,
    core_target: OffscreenTarget,
    waveform_target: OffscreenTarget,
    starmap_target: OffscreenTarget,
    /// Tracks whether `starmap_target` has rendered at least one Star Map pass since the current
    /// GL context's `RenderingSetup` (reset to `false` across Wayland teardown/re-setup).
    starmap_initialized: bool,
    /// Previous FBOs kept alive until `frames_left == 0` AND Slint has bound a newer texture.
    retired_targets: Vec<(u8, OffscreenTarget)>,
    /// Debounces Star Map FBO reallocation during continuous window drag-resizing (~80ms).
    starmap_pending_resize: Option<((u32, u32), Instant)>,
}

#[inline]
fn should_render_starmap(
    render_starmap: bool,
    frame_count: u64,
    starmap_initialized: bool,
) -> bool {
    render_starmap || frame_count < 2 || !starmap_initialized
}

unsafe fn compile_program(
    gl: &glow::Context,
    header: &str,
    vs_body: &str,
    fs_body: &str,
) -> Result<glow::Program, String> {
    unsafe {
        let vs = gl.create_shader(glow::VERTEX_SHADER)?;
        gl.shader_source(vs, &format!("{header}{vs_body}"));
        gl.compile_shader(vs);
        if !gl.get_shader_compile_status(vs) {
            let log = gl.get_shader_info_log(vs);
            gl.delete_shader(vs);
            return Err(format!("VS compile error: {log}"));
        }

        let fs = match gl.create_shader(glow::FRAGMENT_SHADER) {
            Ok(s) => s,
            Err(e) => {
                gl.delete_shader(vs);
                return Err(e);
            }
        };
        gl.shader_source(fs, &format!("{header}{fs_body}"));
        gl.compile_shader(fs);
        if !gl.get_shader_compile_status(fs) {
            let log = gl.get_shader_info_log(fs);
            gl.delete_shader(vs);
            gl.delete_shader(fs);
            return Err(format!("FS compile error: {log}"));
        }

        let prog = match gl.create_program() {
            Ok(p) => p,
            Err(e) => {
                gl.delete_shader(vs);
                gl.delete_shader(fs);
                return Err(e);
            }
        };
        gl.attach_shader(prog, vs);
        gl.attach_shader(prog, fs);
        gl.link_program(prog);
        gl.delete_shader(vs);
        gl.delete_shader(fs);
        if !gl.get_program_link_status(prog) {
            let log = gl.get_program_info_log(prog);
            gl.delete_program(prog);
            return Err(format!("Program link error: {log}"));
        }
        Ok(prog)
    }
}

const FULLSCREEN_VS: &str = r#"
out vec2 v_uv;
void main() {
    vec2 pos = vec2((gl_VertexID == 1) ? 3.0 : -1.0, (gl_VertexID == 2) ? 3.0 : -1.0);
    v_uv = pos * 0.5 + 0.5;
    gl_Position = vec4(pos, 0.0, 1.0);
}
"#;

// ═══════════════════════════════════════════════════════════════════════════
// LAYER 1: OPTICAL ATMOSPHERE UNDERLAY (Obsidian Studio Dark / Porcelain Light)
// ═══════════════════════════════════════════════════════════════════════════
const ATMOSPHERE_FS: &str = r#"
in vec2 v_uv;
out vec4 fragColor;

uniform vec2 u_res;
uniform float u_time;
uniform float u_speed;
uniform float u_dark;
uniform float u_record;
uniform float u_frost;
uniform float u_focus;
uniform float u_error;
uniform vec2 u_orb_center;
uniform vec2 u_parallax;
uniform vec2 u_mouse;
uniform float u_accent;
uniform float u_glow;

float hash21(vec2 p) {
    p = fract(p * vec2(123.34, 456.21));
    p += dot(p, p + 45.32);
    return fract(p.x * p.y);
}

float vnoise(vec2 p) {
    vec2 i = floor(p);
    vec2 f = fract(p);
    vec2 u = f * f * (3.0 - 2.0 * f);
    return mix(
        mix(hash21(i + vec2(0.0, 0.0)), hash21(i + vec2(1.0, 0.0)), u.x),
        mix(hash21(i + vec2(0.0, 1.0)), hash21(i + vec2(1.0, 1.0)), u.x),
        u.y
    );
}

float fbm(vec2 p) {
    float v = 0.0;
    float a = 0.5;
    mat2 rot = mat2(0.80, -0.60, 0.60, 0.80);
    for (int i = 0; i < 4; i++) {
        v += a * vnoise(p);
        p = rot * p * 2.02 + vec2(1.7, 9.2);
        a *= 0.5;
    }
    return v;
}

void accentColors(float idx, float dark, out vec3 cA, out vec3 cB, out vec3 cC) {
    if (idx < 0.5) {
        // Prism (default): ice cyan -> spectral indigo -> orchid refraction
        cA = mix(vec3(0.031, 0.569, 0.698), vec3(0.133, 0.827, 0.933), dark);
        cB = mix(vec3(0.310, 0.275, 0.898), vec3(0.388, 0.400, 0.945), dark);
        cC = mix(vec3(0.753, 0.149, 0.827), vec3(0.910, 0.475, 0.976), dark);
    } else if (idx < 1.5) {
        // Aurora: emerald -> cyan -> indigo
        cA = vec3(0.204, 0.827, 0.600);
        cB = vec3(0.133, 0.827, 0.933);
        cC = vec3(0.388, 0.400, 0.945);
    } else if (idx < 2.5) {
        // Ember: coral -> magenta -> violet
        cA = vec3(0.984, 0.443, 0.522);
        cB = vec3(0.910, 0.475, 0.976);
        cC = vec3(0.545, 0.361, 0.965);
    } else if (idx < 3.5) {
        // Mint: teal -> seafoam -> sky
        cA = vec3(0.176, 0.831, 0.749);
        cB = vec3(0.220, 0.741, 0.973);
        cC = vec3(0.204, 0.827, 0.600);
    } else {
        // Monochrome silver
        cA = vec3(0.78, 0.82, 0.89);
        cB = vec3(0.54, 0.60, 0.70);
        cC = vec3(0.88, 0.91, 0.96);
    }
}

void main() {
    vec2 uv = v_uv;
    float aspect = u_res.x / max(u_res.y, 1.0);
    vec2 p = (uv - 0.5) * vec2(aspect, 1.0) + u_parallax * 0.012;
    float t = u_time * (0.14 + u_speed * 0.14);

    vec3 cA, cB, cC;
    accentColors(u_accent, u_dark, cA, cB, cC);
    if (u_error > 0.005) {
        cA = mix(cA, vec3(0.96, 0.24, 0.36), u_error * 0.64);
        cB = mix(cB, vec3(0.76, 0.11, 0.26), u_error * 0.68);
        cC = mix(cC, vec3(1.00, 0.42, 0.36), u_error * 0.56);
    }
    vec3 gold = vec3(0.961, 0.725, 0.259);

    // Domain-warped optical caustic field
    vec2 q = vec2(fbm(p * 1.45 + vec2(t * 0.6, -t * 0.35)), fbm(p * 1.45 + vec2(-t * 0.45, t * 0.5) + 4.1));
    float warp = fbm(p * 1.9 + q * 1.65 + vec2(t * 0.25, -t * 0.2));
    // Crisp refractive silk ribbon crest
    float caustic = pow(clamp(1.0 - abs(warp * 2.0 - 1.0), 0.0, 1.0), 3.2);
    float ribbon2 = pow(clamp(1.0 - abs(fbm(p * 2.4 - q * 1.3 + t * 0.3) * 2.0 - 1.0), 0.0, 1.0), 4.0);

    // Hero energy focal glow & gold record wave locked dead-center to live Slint Orb position
    vec2 pUi = (uv - 0.5) * vec2(aspect, 1.0);
    vec2 heroCenter = (vec2(u_orb_center.x, 1.0 - u_orb_center.y) - 0.5) * vec2(aspect, 1.0);
    float dHero = length(pUi - heroCenter);
    float heroPool = exp(-dHero * dHero * mix(2.2, 1.15, u_focus));
    float errVig = smoothstep(0.32, 1.05, length((uv - 0.5) * vec2(1.12, 1.0)));

    // Cursor subtle specular wash
    vec2 mp = (vec2(u_mouse.x, 1.0 - u_mouse.y) - 0.5) * vec2(aspect, 1.0);
    float mousePool = exp(-dot(p - mp, p - mp) * 4.5);

    // Record gold shockwave ring
    float recWave = 0.0;
    if (u_record > 0.01) {
        float rr = (1.0 - u_record) * 1.45;
        recWave = exp(-pow((dHero - rr) * 8.5, 2.0)) * u_record;
    }

    float grain = (hash21(gl_FragCoord.xy + fract(u_time) * 7.0) - 0.5);
    float dMix = smoothstep(0.0, 1.0, clamp(u_dark, 0.0, 1.0));

    vec3 darkRes = vec3(0.0);
    if (dMix > 0.001) {
        // OBSIDIAN STUDIO: pure neutral obsidian floor + restrained optical caustics
        vec3 bg = mix(vec3(0.031, 0.035, 0.051), vec3(0.051, 0.059, 0.086), smoothstep(0.0, 1.0, uv.y));
        float energy = (0.26 + u_speed * 0.58 + u_focus * 0.35) * clamp(u_glow, 0.0, 1.5);

        vec3 causticTint = mix(cA, cB, clamp(q.x * 1.15, 0.0, 1.0));
        causticTint = mix(causticTint, cC, clamp(ribbon2 * (0.45 + u_speed * 0.35), 0.0, 0.85));
        if (u_frost > 0.01) {
            causticTint = mix(causticTint, vec3(0.55, 0.82, 0.98), u_frost * 0.7);
        }

        bg += causticTint * (caustic * 0.105 + ribbon2 * 0.07) * energy * (0.42 + heroPool * 1.15);
        float glowMul = clamp(u_glow, 0.0, 1.5);
        bg += mix(cA, cB, 0.55) * heroPool * (0.075 + u_speed * 0.085) * glowMul;
        bg += cA * mousePool * 0.028 * glowMul;
        bg += vec3(0.70, 0.78, 0.95) * exp(-pow((1.0 - uv.y) * 9.0, 2.0)) * 0.025;
        bg += gold * (recWave * 0.35 + heroPool * u_record * 0.16);
        if (u_error > 0.005) {
            float errPulse = 0.85 + 0.15 * sin(u_time * 7.5);
            bg = mix(bg, vec3(0.095, 0.024, 0.038), u_error * 0.38);
            bg += vec3(0.94, 0.16, 0.28) * heroPool * (0.105 * errPulse) * u_error;
            bg += vec3(0.60, 0.06, 0.12) * errVig * 0.16 * u_error;
        }
        bg += vec3(grain * 0.015);
        darkRes = clamp(bg, 0.0, 1.0);
    }

    vec3 lightRes = vec3(0.0);
    if (dMix < 0.999) {
        // PORCELAIN PAPER: warm archival paper + sunlit glass-prism caustics + watercolor wash
        vec3 paper = mix(vec3(0.945, 0.933, 0.902), vec3(0.976, 0.969, 0.951), smoothstep(0.0, 1.0, uv.y));
        float energy = (0.30 + u_speed * 0.48 + u_focus * 0.25) * clamp(u_glow, 0.0, 1.5);

        vec3 paperWhite = vec3(0.975, 0.969, 0.952);
        vec3 washA = mix(paperWhite, cA, u_accent < 0.5 ? 0.28 : (u_accent > 3.5 ? 0.14 : 0.30));
        vec3 washB = mix(paperWhite, cB, u_accent < 0.5 ? 0.22 : (u_accent > 3.5 ? 0.12 : 0.24));
        vec3 washC = mix(paperWhite, cC, u_accent < 0.5 ? 0.22 : (u_accent > 3.5 ? 0.10 : 0.24));

        float prismDiag = sin((p.x * 2.2 - p.y * 1.4) * 3.1 + q.x * 2.6 + t * 0.8) * 0.5 + 0.5;
        vec3 prismTint = mix(washA, mix(washB, washC, prismDiag), clamp(q.y, 0.0, 1.0));

        float inkMask = (caustic * 0.24 + heroPool * 0.30 + ribbon2 * 0.12) * energy;
        vec3 col = mix(paper, prismTint, clamp(inkMask * 0.72, 0.0, 0.42));

        col += vec3(1.0, 0.99, 0.96) * heroPool * 0.035;
        col = mix(col, vec3(0.995, 0.93, 0.72), clamp((recWave * 0.55 + heroPool * u_record * 0.22), 0.0, 0.45));
        if (u_error > 0.005) {
            float errPulse = 0.85 + 0.15 * sin(u_time * 7.5);
            col = mix(col, vec3(0.996, 0.902, 0.916), clamp((0.18 + heroPool * 0.24 * errPulse + errVig * 0.15) * u_error, 0.0, 0.38));
        }
        float fiber = (vnoise(gl_FragCoord.xy * 0.35) - 0.5) * 0.012 + grain * 0.008;
        col += vec3(fiber);
        lightRes = clamp(col, 0.0, 1.0);
    }

    fragColor = vec4(mix(lightRes, darkRes, dMix), 1.0);
}
"#;

// ═══════════════════════════════════════════════════════════════════════════
// LAYER 2A: RAYMARCHED AETHER CORE + GRADUATED BEZEL + 3D SATELLITES FBO
// ═══════════════════════════════════════════════════════════════════════════
const CORE_FS: &str = r#"
in vec2 v_uv;
out vec4 fragColor;

uniform float u_time;
uniform float u_speed;
uniform float u_dark;
uniform float u_hc;
uniform float u_record;
uniform float u_frost;
uniform float u_capture;
uniform float u_capture_prog;
uniform float u_offline;
uniform float u_error;
uniform float u_error_agitation;
uniform float u_accent;
uniform int u_sat_count;
uniform vec4 u_sat_pos[8];   // xyz = 3D orbit pos, w = radius
uniform vec4 u_sat_col[8];   // rgb = category color, w = flags (0=dl, 1=seed, 2=err, 3=extract)

const float PI = 3.14159265359;
const float TAU = 6.28318530718;

float hash31(vec3 p) {
    p = fract(p * 0.1031);
    p += dot(p, p.yzx + 33.33);
    return fract((p.x + p.y) * p.z);
}

float noise3(vec3 p) {
    vec3 i = floor(p);
    vec3 f = fract(p);
    f = f * f * (3.0 - 2.0 * f);
    float n000 = hash31(i + vec3(0,0,0));
    float n100 = hash31(i + vec3(1,0,0));
    float n010 = hash31(i + vec3(0,1,0));
    float n110 = hash31(i + vec3(1,1,0));
    float n001 = hash31(i + vec3(0,0,1));
    float n101 = hash31(i + vec3(1,0,1));
    float n011 = hash31(i + vec3(0,1,1));
    float n111 = hash31(i + vec3(1,1,1));
    float nx00 = mix(n000, n100, f.x);
    float nx10 = mix(n010, n110, f.x);
    float nx01 = mix(n001, n101, f.x);
    float nx11 = mix(n011, n111, f.x);
    return mix(mix(nx00, nx10, f.y), mix(nx01, nx11, f.y), f.z);
}

// ACES Filmic Tone Mapping — prevents highlight clipping to flat white
vec3 aces(vec3 x) {
    const float a = 2.51;
    const float b = 0.03;
    const float c = 2.43;
    const float d = 0.59;
    const float e = 0.14;
    return clamp((x * (a * x + b)) / (x * (c * x + d) + e), 0.0, 1.0);
}

// Smooth volumetric gyroid plasma density inside the optical sphere
float gyroidField(vec3 p, float t) {
    p *= 3.0;
    float g1 = dot(sin(p + t * 0.65), cos(p.yzx - t * 0.48));
    float g2 = dot(sin(p * 1.95 - t * 1.05), cos(p.zxy * 1.95 + t * 0.78));
    return (g1 * 0.62 + g2 * 0.38);
}

mat2 rot2(float a) {
    float c = cos(a), s = sin(a);
    return mat2(c, -s, s, c);
}

void spectrum(float v, float accent, float dark, out vec3 cA, out vec3 cB, out vec3 cC) {
    float d = clamp(dark, 0.0, 1.0);
    if (accent < 0.5) {
        // Prism: deep teal/indigo/magenta inks on Porcelain Light; electric cyan/indigo/orchid on Obsidian Dark
        cA = mix(vec3(0.031, 0.569, 0.698), vec3(0.133, 0.827, 0.933), d);
        cB = mix(vec3(0.310, 0.275, 0.898), vec3(0.388, 0.400, 0.945), d);
        cC = mix(vec3(0.753, 0.149, 0.827), vec3(0.910, 0.475, 0.976), d);
    } else if (accent < 1.5) {
        // Aurora: rich emerald/cerulean/indigo on Porcelain Light; mint/cyan/indigo on Obsidian Dark
        cA = mix(vec3(0.020, 0.588, 0.412), vec3(0.204, 0.827, 0.600), d);
        cB = mix(vec3(0.008, 0.518, 0.780), vec3(0.133, 0.827, 0.933), d);
        cC = mix(vec3(0.310, 0.275, 0.898), vec3(0.388, 0.400, 0.945), d);
    } else if (accent < 2.5) {
        // Ember: deep crimson/orchid/amber on Porcelain Light; coral/fuchsia/gold on Obsidian Dark
        cA = mix(vec3(0.882, 0.114, 0.282), vec3(0.984, 0.443, 0.522), d);
        cB = mix(vec3(0.753, 0.149, 0.827), vec3(0.910, 0.475, 0.976), d);
        cC = mix(vec3(0.851, 0.467, 0.024), vec3(0.961, 0.620, 0.043), d);
    } else if (accent < 3.5) {
        // Mint: deep teal/ocean/emerald on Porcelain Light; aqua/sky/mint on Obsidian Dark
        cA = mix(vec3(0.051, 0.580, 0.533), vec3(0.176, 0.831, 0.749), d);
        cB = mix(vec3(0.012, 0.369, 0.569), vec3(0.220, 0.741, 0.973), d);
        cC = mix(vec3(0.020, 0.588, 0.412), vec3(0.204, 0.827, 0.600), d);
    } else {
        // Monochrome: crisp slate/graphite on Porcelain Light, lunar silver on Obsidian Dark
        cA = mix(vec3(0.20, 0.25, 0.34), vec3(0.84, 0.88, 0.95), d);
        cB = mix(vec3(0.34, 0.40, 0.50), vec3(0.55, 0.62, 0.75), d);
        cC = mix(vec3(0.14, 0.18, 0.26), vec3(0.95, 0.97, 1.0), d);
    }
    // Velocity temperature shift: idle cool lunar -> fast rich prism -> overdrive hot core
    vec3 idleTone = mix(vec3(0.28, 0.42, 0.62), vec3(0.52, 0.68, 0.88), d);
    float wake = smoothstep(0.0, 0.35, v);
    cA = mix(idleTone, cA, 0.45 + 0.55 * wake);
    cC = mix(cB, cC, 0.35 + 0.65 * smoothstep(0.2, 0.9, v));
}

// Premultiplied Porter-Duff "src over dst" — guarantees zero dark halo fringe on Porcelain Light!
vec4 overPma(vec4 dst, vec3 srcRgb, float srcA) {
    srcA = clamp(srcA, 0.0, 1.0);
    return vec4(srcRgb * srcA + dst.rgb * (1.0 - srcA), srcA + dst.a * (1.0 - srcA));
}

// Additive luminous bloom in dark mode; clean chromatic pigment blend in light mode (smooth blend)
vec4 glowBlend(vec4 dst, vec3 rgb, float strength, float dark) {
    strength = clamp(strength, 0.0, 1.0);
    float d = clamp(dark, 0.0, 1.0);
    vec4 darkOut = vec4(dst.rgb + rgb * strength, max(dst.a, strength * 0.85));
    vec4 lightOut = overPma(dst, rgb, strength * 0.72);
    return mix(lightOut, darkOut, d);
}

// Render satellites filtered by back (frontPass=false, z<0) or front (frontPass=true, z>=0)
void drawSatellites(vec2 p, vec2 coreCenter, float coreR, bool frontPass, inout vec4 acc) {
    for (int i = 0; i < 8; i++) {
        if (i >= u_sat_count) break;
        vec4 sp = u_sat_pos[i];
        vec4 sc = u_sat_col[i];
        bool isFront = sp.z >= 0.0;
        if (isFront != frontPass) continue;

        float depthScale = 1.0 + sp.z * 0.22;
        vec2 spos = sp.xy;
        float sr = sp.w * depthScale;
        vec3 srgb = sc.rgb;
        bool isExtracting = sc.w > 2.5;
        if (sc.w > 1.5 && sc.w < 2.5) {
            float flick = 0.65 + 0.35 * sin(u_time * 18.0);
            srgb = vec3(0.984, 0.443, 0.522) * flick;
        } else if (sc.w > 0.5 && sc.w < 1.5) {
            srgb = vec3(0.204, 0.827, 0.600);
        } else if (isExtracting) {
            float unfold = 0.5 + 0.5 * sin(u_time * 5.2 + float(i) * 1.4);
            srgb = mix(vec3(0.663, 0.333, 0.969), vec3(0.204, 0.827, 0.600), unfold);
        }

        float dSat = clamp(u_dark, 0.0, 1.0);
        // Curved luminous particle filament streaming between satellite and Core
        vec2 toCore = coreCenter - spos;
        float len = max(length(toCore), 0.001);
        vec2 dir = toCore / len;
        vec2 perp = vec2(-dir.y, dir.x);
        float proj = clamp(dot(p - spos, dir) / len, 0.0, 1.0);
        vec2 curvePt = mix(spos, coreCenter, proj) + perp * sin(proj * PI) * 0.065;
        float dCurve = length(p - curvePt);
        float streamDir = (sc.w > 0.5 && sc.w < 1.5) ? -1.0 : 1.0;
        float beads = 0.55 + 0.45 * sin(proj * 26.0 - u_time * 7.5 * streamDir + float(i) * 2.1);
        float streamMask = exp(-dCurve * dCurve * 1900.0) * smoothstep(0.0, 0.12, proj) * smoothstep(1.0, 0.28, proj);
        float streamIntensity = streamMask * (0.35 + 0.65 * beads) * (0.45 + 0.55 * u_speed);
        acc = glowBlend(acc, srgb, streamIntensity * mix(0.78, 0.92, dSat), u_dark);

        // Satellite glass bead + soft pure-color halo + unfolding dual ring when extracting
        float ds = length(p - spos);
        float halo = exp(-ds * ds / max(sr * sr * 6.0, 0.0001));
        float bead = smoothstep(sr, sr * 0.60, ds);
        float spec = smoothstep(sr * 0.48, 0.0, length(p - spos - vec2(-sr * 0.28, sr * 0.28)));
        vec3 beadCol = mix(srgb, vec3(1.0), 0.30 + spec * 0.70);

        acc = glowBlend(acc, srgb, halo * mix(0.32, 0.55, dSat), u_dark);
        if (isExtracting) {
            float ringPhase = fract(u_time * 1.15 + float(i) * 0.33);
            float exR = sr * (1.35 + ringPhase * 1.45);
            float exRing = smoothstep(sr * 0.32, sr * 0.06, abs(ds - exR)) * (1.0 - ringPhase);
            acc = glowBlend(acc, vec3(0.204, 0.827, 0.600), exRing * 0.85, u_dark);
        }
        acc = overPma(acc, beadCol, bead);
    }
}

void main() {
    vec2 p = (v_uv - 0.5) * 2.0; // [-1, 1]
    float coreR = 0.49;
    bool isHc = u_hc > 0.5;

    // Hectic erratic Orb darting & nervous tremor when something fails (suppressed in High Contrast)
    vec2 errOffset = vec2(0.0);
    vec2 errTrail = vec2(0.0);
    float errAg = clamp(u_error_agitation, 0.0, 1.0);
    if (errAg > 0.005 && !isHc) {
        float et = u_time;
        float jx = sin(et * 9.7) * 0.42
                 + sin(et * 17.3 + 1.4) * 0.30
                 + cos(et * 29.1 + 0.7) * 0.16
                 + sin(et * 47.0) * 0.12 * smoothstep(0.35, 0.95, sin(et * 6.3));
        float jy = cos(et * 11.3 + 0.5) * 0.42
                 + sin(et * 19.9 + 2.6) * 0.30
                 + sin(et * 31.7 + 1.9) * 0.16
                 + cos(et * 43.0) * 0.12 * smoothstep(0.35, 0.95, cos(et * 7.1));
        errOffset = vec2(jx, jy) * 0.115 * errAg;

        float pt = et - 0.055;
        float px2 = sin(pt * 9.7) * 0.42
                  + sin(pt * 17.3 + 1.4) * 0.30
                  + cos(pt * 29.1 + 0.7) * 0.16
                  + sin(pt * 47.0) * 0.12 * smoothstep(0.35, 0.95, sin(pt * 6.3));
        float py2 = cos(pt * 11.3 + 0.5) * 0.42
                  + sin(pt * 19.9 + 2.6) * 0.30
                  + sin(pt * 31.7 + 1.9) * 0.16
                  + cos(pt * 43.0) * 0.12 * smoothstep(0.35, 0.95, cos(pt * 7.1));
        errTrail = vec2(px2, py2) * 0.115 * errAg;
    }

    vec2 pCore = p - errOffset;
    float rCore = length(pCore);
    vec2 pBezel = p - errOffset * 0.16;
    float rBezel = length(pBezel);

    vec3 cA, cB, cC;
    spectrum(u_speed, u_accent, u_dark, cA, cB, cC);
    vec3 errA = vec3(0.988, 0.282, 0.388);
    vec3 errB = vec3(0.882, 0.114, 0.282);
    vec3 errC = vec3(1.000, 0.480, 0.340);
    if (u_error > 0.005) {
        cA = mix(cA, errA, u_error * 0.88);
        cB = mix(cB, errB, u_error * 0.90);
        cC = mix(cC, errC, u_error * 0.85);
    }
    vec3 gold = vec3(0.961, 0.725, 0.259);
    vec3 goldHi = vec3(1.0, 0.945, 0.72);
    vec3 amber = vec3(0.961, 0.620, 0.043);

    // Pure premultiplied RGBA accumulator (no double premultiplication at output!)
    vec4 acc = vec4(0.0);

    // 1. Soft optical caustic aura (dark) <-> sunlit rainbow prism cast (light) — zero haze in High Contrast
    float dMix = smoothstep(0.0, 1.0, clamp(u_dark, 0.0, 1.0));
    if (!isHc) {
        if (dMix > 0.001) {
            float aura = exp(-rCore * rCore * 3.6) * (0.32 + u_speed * 0.38 + u_error * 0.24) * dMix;
            vec3 auraCol = mix(cA, cB, 0.5 + 0.5 * sin(u_time * 0.6 + pCore.x * 2.5));
            if (u_record > 0.05) auraCol = mix(auraCol, gold, u_record * 0.75);
            if (u_capture > 0.5) auraCol = mix(auraCol, amber, 0.38);
            if (u_offline > 0.5) auraCol = vec3(0.45, 0.50, 0.58);
            acc = glowBlend(acc, auraCol, aura, 1.0);
        }
        if (dMix < 0.999) {
            vec2 cOff = pCore - vec2(0.07, -0.09);
            float cDist = length(cOff);
            float shadow = exp(-cDist * cDist * 5.2) * (0.22 + u_error * 0.08) * (1.0 - dMix);
            float caustBand = sin(cDist * 18.0 - u_time * 1.4 + atan(cOff.y, cOff.x) * 2.0) * 0.5 + 0.5;
            vec3 prismCast = mix(cA, cB, caustBand);
            if (u_record > 0.05) prismCast = mix(prismCast, gold, u_record * 0.8);
            acc = overPma(acc, prismCast, shadow);
        }
    }

    // 2. Precision 60-tick graduated aerospace/watch telemetry bezel + orbital guide ring
    float bezelR = 0.74;
    float ringBand = abs(rBezel - bezelR);
    float guideRing = smoothstep(isHc ? 0.014 : 0.0085, 0.0015, ringBand)
                    * (isHc ? 0.92 : (0.24 + u_error * 0.14));
    vec3 tickCol = isHc
        ? mix(vec3(0.04, 0.05, 0.08), vec3(0.98, 0.99, 1.0), dMix)
        : mix(vec3(0.22, 0.26, 0.36), vec3(0.84, 0.90, 0.98), dMix);
    if (u_error > 0.005 && !isHc) {
        tickCol = mix(tickCol, errA, u_error * 0.45);
    }
    acc = overPma(acc, tickCol, guideRing);

    float ang = atan(pBezel.y, pBezel.x); // -PI..PI
    float normAng = fract((ang + PI * 0.5) / TAU); // 0 at top
    float cwAng = fract((PI * 0.5 - ang) / TAU);   // 0 at 12 o'clock, advancing clockwise
    float tickIdx = normAng * 60.0;
    float tickDist = abs(fract(tickIdx + 0.5) - 0.5) / 60.0 * TAU * bezelR;
    bool isMajor = mod(floor(tickIdx + 0.5), 5.0) < 0.5;
    float tickHalfLen = isMajor ? 0.044 : 0.021;
    float tickMask = smoothstep(isMajor ? 0.0068 : 0.0044, 0.0015, tickDist)
                   * smoothstep(tickHalfLen + 0.006, tickHalfLen - 0.004, ringBand);
    float tickAlpha = tickMask * (isHc ? (isMajor ? 0.96 : 0.62) : (isMajor ? 0.48 : 0.24));
    acc = overPma(acc, tickCol, tickAlpha);

    // Active velocity arc — or live Capture Assistant progress sweep arc from 12 o'clock
    if (u_capture > 0.5) {
        float capSpan = clamp(u_capture_prog, 0.06, 0.99);
        float capMask = smoothstep(isHc ? 0.020 : 0.015, 0.003, ringBand)
                      * smoothstep(0.0, 0.015, cwAng)
                      * smoothstep(capSpan + 0.015, capSpan - 0.008, cwAng);
        vec3 capArcCol = isHc
            ? mix(vec3(0.71, 0.33, 0.03), vec3(1.0, 0.80, 0.20), dMix)
            : mix(amber, vec3(0.204, 0.827, 0.600), clamp(cwAng / max(capSpan, 0.01), 0.0, 1.0) * 0.55);
        acc = overPma(acc, capArcCol, capMask * 0.98);
        if (!isHc) {
            float capHeadDist = abs(cwAng - capSpan);
            float capHead = exp(-pow(capHeadDist * 38.0, 2.0)) * smoothstep(0.032, 0.004, ringBand);
            acc = glowBlend(acc, mix(capArcCol, vec3(1.0), 0.50), capHead, u_dark);
            float cr = 0.55 + fract(u_time * 0.75) * 0.36;
            float cp = exp(-pow((rBezel - cr) * 28.0, 2.0)) * (1.0 - fract(u_time * 0.75));
            acc = glowBlend(acc, amber, cp * 0.85, u_dark);
        }
    } else {
        float arcSpan = clamp(0.22 + max(u_speed, u_error * 0.45) * 0.70, 0.20, 0.94);
        float errJitter = isHc ? 0.0 : u_error * sin(u_time * 22.0) * 0.028;
        float rotPhase = fract(normAng - u_time * (0.06 + u_speed * 0.14 + u_error * 0.22) + errJitter);
        float arcMask = smoothstep(isHc ? 0.020 : 0.013, 0.003, ringBand)
                      * smoothstep(0.0, 0.06, rotPhase)
                      * smoothstep(arcSpan + 0.02, arcSpan - 0.02, rotPhase);
        vec3 arcCol = isHc
            ? (u_error > 0.5
                ? mix(vec3(0.72, 0.11, 0.11), vec3(1.0, 0.36, 0.46), dMix)
                : mix(vec3(0.01, 0.41, 0.63), vec3(0.22, 0.74, 0.97), dMix))
            : mix(cA, cC, rotPhase / max(arcSpan, 0.01));
        if (!isHc) {
            if (u_record > 0.05) arcCol = mix(arcCol, gold, u_record);
            if (u_frost > 0.2) arcCol = mix(arcCol, vec3(0.58, 0.85, 0.98), u_frost);
        }
        float arcVis = isHc ? 1.0 : max(0.45 + 0.55 * smoothstep(0.0, 0.25, u_speed), u_error * 0.85);
        acc = overPma(acc, arcCol, arcMask * arcVis * (isHc ? 1.0 : 0.92));
        if (!isHc) {
            float headDist = abs(rotPhase - arcSpan);
            float arcHead = exp(-pow(headDist * 38.0, 2.0)) * smoothstep(0.032, 0.004, ringBand);
            acc = glowBlend(acc, mix(arcCol, vec3(1.0), 0.50), arcHead * arcVis, u_dark);
        }
    }

    // Failure Alert rapid crimson warning sonar pulse + kinetic afterimage wake (disabled in High Contrast)
    if (errAg > 0.005 && u_error > 0.05 && !isHc) {
        float ef = fract(u_time * 1.25);
        float er = 0.56 + ef * 0.38;
        float ep = exp(-pow((rBezel - er) * 32.0, 2.0)) * (1.0 - ef) * u_error * errAg;
        acc = glowBlend(acc, errA, ep * 0.72, u_dark);

        float rTr = length(p - errTrail);
        float wakeRing = smoothstep(coreR + 0.03, coreR - 0.10, rTr) * smoothstep(coreR * 0.35, coreR * 0.95, rTr);
        acc = glowBlend(acc, errA, wakeRing * 0.34 * errAg, u_dark);
    }

    // Back-hemisphere satellites (behind Core!)
    drawSatellites(p, errOffset, coreR, false, acc);

    // 3. RAYMARCHED 3D OPTICAL GLASS + VOLUMETRIC LIQUID-PLASMA SPHERE (or crisp High Contrast sphere)
    if (rCore < coreR + 0.025) {
        float edgeAA = smoothstep(coreR + 0.012, coreR - 0.006, rCore);
        if (isHc) {
            vec3 hcBg = mix(vec3(0.96, 0.98, 1.0), vec3(0.03, 0.04, 0.07), dMix);
            vec3 hcCore = u_error > 0.5
                ? mix(vec3(0.72, 0.11, 0.11), vec3(1.0, 0.36, 0.46), dMix)
                : (u_capture > 0.5
                    ? mix(vec3(0.71, 0.33, 0.03), vec3(1.0, 0.80, 0.20), dMix)
                    : mix(vec3(0.01, 0.41, 0.63), vec3(0.22, 0.74, 0.97), dMix));
            float innerRing = smoothstep(0.030, 0.004, abs(rCore - coreR * 0.62));
            float outerRim = smoothstep(0.046, 0.008, abs(rCore - (coreR - 0.014)));
            vec3 hcRim = mix(vec3(0.0, 0.0, 0.0), vec3(1.0, 1.0, 1.0), dMix);
            vec3 hcCol = mix(hcBg, hcCore, smoothstep(coreR * 0.85, coreR * 0.18, rCore) * 0.88);
            hcCol = mix(hcCol, hcRim, clamp(innerRing * 0.55 + outerRim, 0.0, 1.0));
            acc = overPma(acc, hcCol, edgeAA);
        } else {
            float z2 = max(coreR * coreR - rCore * rCore, 0.0);
            float z = sqrt(z2);
            vec3 N = normalize(vec3(pCore, z));
            vec3 V = vec3(0.0, 0.0, 1.0);
            vec3 L1 = normalize(vec3(-0.46, 0.62, 0.63));
            vec3 L2 = normalize(vec3(0.64, -0.44, 0.62));

            float NoV = clamp(dot(N, V), 0.0, 1.0);

            // Volumetric march inside the glass sphere (10 crisp layered ribbon steps)
            vec3 accum = vec3(0.0);
            float densSum = 0.0;
            vec3 rayDir = refract(-V, N, 1.0 / 1.42);
            vec3 pos = vec3(pCore / coreR, z / coreR);
            float spin = u_time * (0.48 + u_speed * 1.12 + u_error * 1.55);

            for (int s = 0; s < 10; s++) {
                float ft = (float(s) + 0.5) / 10.0;
                vec3 sp = pos + rayDir * (ft * 1.38);
                sp.xz = rot2(spin * 0.65) * sp.xz;
                sp.xy = rot2(spin * 0.26 + ft * 0.65) * sp.xy;
                float g = gyroidField(sp, u_time * (0.65 + u_speed * 0.88 + u_error * 1.35));
                float ribbon = pow(exp(-abs(g) * (4.8 - min(u_speed + u_error * 0.5, 1.0) * 0.45)), 1.45);
                float heart = exp(-dot(sp, sp) * 2.6) * (0.24 + min(u_speed + u_error * 0.65, 1.1) * 0.30);

                vec3 tint = mix(cA, cB, clamp(sp.y * 0.68 + 0.5, 0.0, 1.0));
                tint = mix(tint, cC, clamp(ribbon * 0.72 + sp.x * 0.42, 0.0, 1.0));
                if (u_record > 0.02) {
                    tint = mix(tint, mix(gold, goldHi, ribbon * 0.72), u_record * 0.92);
                }
                if (u_frost > 0.02) {
                    float ice = noise3(sp * 6.0);
                    tint = mix(tint, vec3(0.55, 0.84, 1.0) * (0.72 + 0.32 * ice), u_frost * 0.85);
                }
                if (u_offline > 0.5) {
                    float lum = dot(tint, vec3(0.3, 0.59, 0.11));
                    tint = vec3(lum * 0.70, lum * 0.75, lum * 0.85);
                }

                float w = (ribbon * 0.84 + heart * 0.30) * (1.0 - ft * 0.32);
                accum += tint * w;
                densSum += w;
            }
            // Rich dark obsidian depth between vivid 3D glowing ribbons at all velocities
            float fillFactor = clamp(densSum * 0.40, 0.0, 0.88);
            vec3 ribbonCol = accum / max(densSum, 0.38);

            vec3 H1 = normalize(L1 + V);
            vec3 H2 = normalize(L2 + V);
            float specMain = pow(max(dot(N, H1), 0.0), 96.0);
            float specSharp = pow(max(dot(N, H1), 0.0), 300.0);
            float specRim = pow(max(dot(N, H2), 0.0), 28.0);

            vec3 dispRim = vec3(
                pow(1.0 - NoV, 2.7),
                pow(1.0 - NoV, 3.4),
                pow(1.0 - NoV, 4.2)
            ) * mix(mix(cA, cC, 0.48), goldHi, u_record);

            float idleBreath = 1.0 + 0.045 * sin(u_time * 1.8) * (1.0 - smoothstep(0.0, 0.3, u_speed));
            float errFlicker = (1.0 + 0.14 * sin(u_time * 18.0) * u_error) * idleBreath;
            vec3 darkSphere = vec3(0.0);
            if (dMix > 0.001) {
                vec3 obsidianCore = mix(vec3(0.018, 0.024, 0.056), vec3(0.075, 0.014, 0.028), u_error * 0.75);
                float plasmaGain = (0.66 + min(u_speed + u_error * 0.55, 1.15) * 0.46) * errFlicker;
                darkSphere = mix(obsidianCore, ribbonCol * plasmaGain, fillFactor * (0.64 + 0.24 * NoV));
                darkSphere *= mix(0.68, 1.0, smoothstep(0.0, 0.34, NoV));
                darkSphere += dispRim * (0.64 + min(u_speed + u_error * 0.5, 1.0) * 0.24);
                darkSphere += vec3(0.94, 0.98, 1.0) * (specMain * 0.42 + specSharp * 0.88);
                darkSphere += mix(cC, gold, u_record) * specRim * 0.22;
                darkSphere = aces(darkSphere * 1.12);
            }
            vec3 lightSphere = vec3(0.0);
            if (dMix < 0.999) {
                vec3 crystalBase = mix(vec3(0.92, 0.96, 0.995), vec3(0.99, 0.91, 0.93), u_error * 0.65);
                vec3 deepInk = mix(cA * 0.68, cB * 0.78, 0.5) * 0.84;
                vec3 inkSwirl = mix(deepInk, ribbonCol * 0.84 * errFlicker, 0.70);
                lightSphere = mix(crystalBase, inkSwirl, clamp(fillFactor * 0.86 + 0.14 * (1.0 - NoV), 0.0, 0.86));
                lightSphere *= mix(0.70, 1.0, smoothstep(0.02, 0.32, NoV));
                lightSphere += dispRim * 0.38;
                lightSphere += vec3(1.0) * (specMain * 0.58 + specSharp * 1.0);
                lightSphere = clamp(lightSphere, 0.0, 1.0);
            }
            vec3 sphereCol = mix(lightSphere, darkSphere, dMix);

            float rimLine = smoothstep(0.042, 0.0, abs(rCore - (coreR - 0.010)));
            vec3 rimTint = mix(mix(vec3(0.86, 0.95, 1.0), vec3(1.0, 0.72, 0.76), u_error * 0.80), goldHi, u_record);
            sphereCol += rimTint * rimLine * mix(0.55, 0.38, dMix);

            acc = overPma(acc, clamp(sphereCol, 0.0, 1.0), edgeAA);
        }
    }

    // 4. Champagne Gold speed-record expanding corona ring (skipped in High Contrast)
    if (u_record > 0.02 && !isHc) {
        float rr = coreR + (1.0 - u_record) * 0.42;
        float ring = exp(-pow((rCore - rr) * 62.0, 2.0)) * u_record;
        acc = glowBlend(acc, goldHi, ring, u_dark);
    }

    // Front-hemisphere satellites (orbiting in front of Core!)
    drawSatellites(p, errOffset, coreR, true, acc);

    // Slint 1.19 FemtoVG imports BorrowedOpenGLTexture without ImageFlags::PREMULTIPLIED
    // (it expects straight RGBA and premultiplies in its own compositor shader).
    // Un-premultiply `acc` cleanly so Porcelain Light has 0% dark alpha fringe!
    float outA = clamp(acc.a, 0.0, 1.0);
    vec3 outRgb = outA > 0.0005 ? clamp(acc.rgb / outA, 0.0, 1.0) : vec3(0.0);
    fragColor = vec4(outRgb, outA);
}
"#;

// ═══════════════════════════════════════════════════════════════════════════
// LAYER 2B: GPU LIVING VELOCITY WAVEFORM FBO
// ═══════════════════════════════════════════════════════════════════════════
const WAVEFORM_FS: &str = r#"
in vec2 v_uv;
out vec4 fragColor;

uniform float u_time;
uniform float u_dark;
uniform float u_hc;
uniform float u_aspect;
uniform float u_record;
uniform float u_error;
uniform float u_accent;
uniform float u_peak_norm;
uniform float u_samples[60];

float hermiteTangent(int idx) {
    if (idx <= 0) return u_samples[1] - u_samples[0];
    if (idx >= 59) return u_samples[59] - u_samples[58];
    float d0 = u_samples[idx] - u_samples[idx - 1];
    float d1 = u_samples[idx + 1] - u_samples[idx];
    if (d0 * d1 <= 0.0) return 0.0;
    return 0.5 * (d0 + d1);
}

// Fritsch-Carlson monotonic cubic Hermite spline (zero overshoot/ringing on spikes!)
float sampleMonotonic(float x, out float dy_dx_norm) {
    float pos = clamp(x, 0.0, 1.0) * 59.0;
    int i1 = min(int(floor(pos)), 58);
    int i2 = i1 + 1;
    float t = clamp(pos - float(i1), 0.0, 1.0);
    float y1 = u_samples[i1];
    float y2 = u_samples[i2];
    float delta = y2 - y1;
    float m1 = hermiteTangent(i1);
    float m2 = hermiteTangent(i2);
    if (abs(delta) < 0.0001) {
        m1 = 0.0;
        m2 = 0.0;
    } else {
        float a = m1 / delta;
        float b = m2 / delta;
        float h2 = a * a + b * b;
        if (h2 > 9.0) {
            float tau = 3.0 / sqrt(h2);
            m1 = tau * a * delta;
            m2 = tau * b * delta;
        }
    }
    float t2 = t * t;
    float t3 = t2 * t;
    float h00 = 2.0 * t3 - 3.0 * t2 + 1.0;
    float h10 = t3 - 2.0 * t2 + t;
    float h01 = -2.0 * t3 + 3.0 * t2;
    float h11 = t3 - t2;
    float val = clamp(h00 * y1 + h10 * m1 + h01 * y2 + h11 * m2, 0.0, 1.0);
    // Analytic derivative wrt normalized x (for gradient-normalized Euclidean AA!)
    float dh00 = 6.0 * t2 - 6.0 * t;
    float dh10 = 3.0 * t2 - 4.0 * t + 1.0;
    float dh01 = -6.0 * t2 + 6.0 * t;
    float dh11 = 3.0 * t2 - 2.0 * t;
    dy_dx_norm = (dh00 * y1 + dh10 * m1 + dh01 * y2 + dh11 * m2) * 59.0;
    return val;
}

vec4 overW(vec4 dst, vec3 rgb, float a) {
    a = clamp(a, 0.0, 1.0);
    return vec4(rgb * a + dst.rgb * (1.0 - a), a + dst.a * (1.0 - a));
}

void main() {
    vec2 uv = v_uv;
    float padX = 0.018;
    float padBot = 0.08;
    float padTop = 0.14;
    float plotH = 1.0 - padBot - padTop;
    bool isHc = u_hc > 0.5;
    float aspect = clamp(u_aspect, 1.5, 12.0);

    // Pure premultiplied RGBA accumulator (zero dark-fringe smudge on Porcelain Light!)
    vec4 acc = vec4(0.0);

    float dMix = smoothstep(0.0, 1.0, clamp(u_dark, 0.0, 1.0));

    // Subtle instrument horizontal gridlines (25% / 50% / 75%)
    for (int g = 1; g <= 3; g++) {
        float gy = padBot + plotH * (float(g) * 0.25);
        float dash = step(0.45, fract(uv.x * 48.0));
        float line = smoothstep(0.008, 0.001, abs(uv.y - gy)) * dash;
        vec3 gCol = isHc
            ? mix(vec3(0.08, 0.10, 0.16), vec3(0.92, 0.95, 1.0), dMix)
            : mix(vec3(0.24, 0.28, 0.38), vec3(0.85, 0.90, 1.0), dMix);
        acc = overW(acc, gCol, line * (isHc ? 0.30 : mix(0.10, 0.08, dMix)));
    }

    // Peak / Record dotted horizon line
    if (u_peak_norm > 0.08) {
        float py = padBot + plotH * clamp(u_peak_norm, 0.05, 0.98);
        float dash = step(0.4, fract(uv.x * 64.0));
        float pline = smoothstep(0.009, 0.001, abs(uv.y - py)) * dash;
        vec3 pCol = isHc
            ? mix(vec3(0.01, 0.41, 0.63), vec3(0.22, 0.74, 0.97), dMix)
            : (u_record > 0.05
                ? vec3(0.961, 0.725, 0.259)
                : mix(vec3(0.31, 0.275, 0.898), vec3(0.388, 0.400, 0.945), dMix));
        acc = overW(acc, pCol, pline * (isHc ? 0.70 : (u_record > 0.05 ? 0.55 : 0.22)));
    }

    float sx = clamp((uv.x - padX) / (1.0 - padX * 2.0), 0.0, 1.0);
    float dyDx = 0.0;
    float curveVal = sampleMonotonic(sx, dyDx);
    float curveY = padBot + curveVal * plotH;

    // Energy Spectrum palette along horizontal sweep (or WCAG AAA High Contrast)
    vec3 cCyan, cIndigo, cOrchid;
    if (isHc) {
        cCyan = mix(vec3(0.012, 0.412, 0.631), vec3(0.220, 0.741, 0.973), dMix);
        cIndigo = mix(vec3(0.118, 0.227, 0.541), vec3(0.576, 0.773, 0.992), dMix);
        cOrchid = mix(vec3(0.0, 0.0, 0.0), vec3(1.0, 1.0, 1.0), dMix);
    } else if (u_accent < 0.5) {
        cCyan = mix(vec3(0.031, 0.569, 0.698), vec3(0.133, 0.827, 0.933), dMix);
        cIndigo = mix(vec3(0.310, 0.275, 0.898), vec3(0.388, 0.400, 0.945), dMix);
        cOrchid = mix(vec3(0.753, 0.149, 0.827), vec3(0.910, 0.475, 0.976), dMix);
    } else if (u_accent < 1.5) {
        cCyan = mix(vec3(0.020, 0.588, 0.412), vec3(0.204, 0.827, 0.600), dMix);
        cIndigo = mix(vec3(0.008, 0.518, 0.780), vec3(0.133, 0.827, 0.933), dMix);
        cOrchid = mix(vec3(0.310, 0.275, 0.898), vec3(0.388, 0.400, 0.945), dMix);
    } else if (u_accent < 2.5) {
        cCyan = mix(vec3(0.882, 0.114, 0.282), vec3(0.984, 0.443, 0.522), dMix);
        cIndigo = mix(vec3(0.753, 0.149, 0.827), vec3(0.910, 0.475, 0.976), dMix);
        cOrchid = mix(vec3(0.851, 0.467, 0.024), vec3(0.961, 0.620, 0.043), dMix);
    } else if (u_accent < 3.5) {
        cCyan = mix(vec3(0.051, 0.580, 0.533), vec3(0.176, 0.831, 0.749), dMix);
        cIndigo = mix(vec3(0.012, 0.369, 0.569), vec3(0.220, 0.741, 0.973), dMix);
        cOrchid = mix(vec3(0.020, 0.588, 0.412), vec3(0.204, 0.827, 0.600), dMix);
    } else {
        cCyan = mix(vec3(0.22, 0.25, 0.32), vec3(0.84, 0.88, 0.95), dMix);
        cIndigo = mix(vec3(0.38, 0.42, 0.50), vec3(0.62, 0.68, 0.78), dMix);
        cOrchid = mix(vec3(0.16, 0.19, 0.26), vec3(0.94, 0.96, 1.0), dMix);
    }
    vec3 gold = vec3(0.961, 0.725, 0.259);
    vec3 strokeCol = sx < 0.55
        ? mix(cCyan, cIndigo, sx / 0.55)
        : mix(cIndigo, cOrchid, (sx - 0.55) / 0.45);
    if (!isHc && u_error > 0.01 && u_record <= 0.05) {
        strokeCol = mix(strokeCol, vec3(0.961, 0.263, 0.380), u_error * 0.65);
    }
    if (!isHc && u_record > 0.05) {
        strokeCol = mix(strokeCol, gold, u_record * 0.85);
    }

    // Translucent area fill below curve with gentle traveling shimmer (flat crisp fill in HC)
    if (uv.y >= padBot && uv.y <= curveY && uv.x >= padX && uv.x <= 1.0 - padX) {
        float vGrad = smoothstep(padBot, curveY, uv.y);
        float shimmer = isHc ? 1.0 : (0.88 + 0.12 * sin(uv.x * 16.0 - u_time * 3.5));
        float fillA = pow(vGrad, 1.6) * (isHc ? mix(0.16, 0.24, dMix) : mix(0.18, 0.34, dMix)) * shimmer;
        acc = overW(acc, strokeCol, fillA);
    }

    // Gradient-normalized Euclidean AA distance -> uniform crisp stroke width on steep spikes!
    float slopeScreen = (dyDx * plotH) / (aspect * (1.0 - padX * 2.0));
    float dPerp = abs(uv.y - curveY) / sqrt(1.0 + slopeScreen * slopeScreen);
    if (!isHc) {
        float halo = exp(-dPerp * dPerp * 420.0) * mix(0.18, 0.42, dMix);
        vec4 haloDark = vec4(acc.rgb + strokeCol * halo, max(acc.a, halo * 0.80));
        vec4 haloLight = overW(acc, strokeCol, halo * 0.65);
        acc = mix(haloLight, haloDark, dMix);
    }
    float line = smoothstep(isHc ? 0.028 : 0.022, 0.005, dPerp);
    acc = overW(acc, mix(strokeCol, vec3(1.0), isHc ? 0.0 : mix(0.06, 0.28, dMix)), line);

    // Trailing live beacon dot on rightmost sample (with smooth right-edge containment)
    vec2 tip = vec2(1.0 - padX, padBot + u_samples[59] * plotH);
    vec2 dTip = (uv - tip) * vec2(aspect, 1.0);
    float rTip = length(dTip);
    vec3 tipCol = isHc
        ? cOrchid
        : (u_record > 0.05
            ? gold
            : mix(cOrchid, vec3(0.988, 0.320, 0.420), u_error * 0.72));
    if (!isHc) {
        float tipHalo = exp(-rTip * rTip * 22.0) * mix(0.30, 0.72, dMix);
        vec4 tipDark = vec4(acc.rgb + tipCol * tipHalo, max(acc.a, tipHalo * 0.70));
        vec4 tipLight = overW(acc, tipCol, tipHalo * 0.65);
        acc = mix(tipLight, tipDark, dMix);
    }
    float tipDot = smoothstep(isHc ? 0.060 : 0.052, 0.020, rTip);
    acc = overW(acc, mix(tipCol, vec3(1.0), isHc ? 0.0 : 0.45), tipDot);

    // Smooth edge fades (left emergence from Core + clean right tip fade)
    // Output straight RGBA (FemtoVG BorrowedOpenGLTexture premultiplies during composite).
    float edgeFade = smoothstep(0.0, 0.24, uv.x) * smoothstep(1.0, 0.985, uv.x);
    float outA = clamp(acc.a * edgeFade, 0.0, 1.0);
    vec3 outRgb = acc.a > 0.0005 ? clamp(acc.rgb / acc.a, 0.0, 1.0) : vec3(0.0);
    fragColor = vec4(outRgb, outA);
}
"#;

// ═══════════════════════════════════════════════════════════════════════════
// LAYER 2C: 1:1 NATIVE-PIXEL SHARP REACTIVE UNIVERSE CONSTELLATION STAR MAP
// ═══════════════════════════════════════════════════════════════════════════
const STARMAP_FS: &str = r#"
in vec2 v_uv;
out vec4 fragColor;

uniform vec2 u_res;
uniform float u_aspect;
uniform float u_corner_frac;
uniform float u_time;
uniform float u_dark;
uniform float u_hc;
uniform float u_accent;
uniform float u_speed;
uniform float u_record;
uniform float u_error;
uniform float u_frost;
uniform float u_capture;
uniform vec2 u_parallax;
uniform vec2 u_cursor;
uniform int u_star_count;
uniform vec4 u_star_pos[48]; // xy = pos, z = size, w = cluster
uniform vec4 u_star_col[48]; // rgb = color, w = brightness

float hash21(vec2 p) {
    p = fract(p * vec2(234.34, 435.345));
    p += dot(p, p + 34.23);
    return fract(p.x * p.y);
}

float vnoise(vec2 p) {
    vec2 i = floor(p);
    vec2 f = fract(p);
    vec2 u = f * f * (3.0 - 2.0 * f);
    return mix(
        mix(hash21(i + vec2(0.0, 0.0)), hash21(i + vec2(1.0, 0.0)), u.x),
        mix(hash21(i + vec2(0.0, 1.0)), hash21(i + vec2(1.0, 1.0)), u.x),
        u.y
    );
}

float fbm(vec2 p) {
    float v = 0.0;
    float a = 0.5;
    mat2 r = mat2(0.80, -0.60, 0.60, 0.80);
    for (int i = 0; i < 4; i++) {
        v += a * vnoise(p);
        p = r * p * 2.06 + vec2(3.1, 7.4);
        a *= 0.5;
    }
    return v;
}

float sdSegment(vec2 p, vec2 a, vec2 b, out float segT) {
    vec2 pa = p - a, ba = b - a;
    segT = clamp(dot(pa, ba) / max(dot(ba, ba), 0.00001), 0.0, 1.0);
    return length(pa - ba * segT);
}

// 100% isotropic true-circle razor-sharp pinpoint starfield (NEVER squished or oval-stretched!)
// Returns vec4(tintRgb, alphaIntensity) so Light mode alpha-blends crisp ink stars cleanly
// instead of subtracting RGB!
vec4 pinpointStars(
    vec2 uv, vec2 asp, float px, float scale, float density, float drift,
    vec2 par, float time, float seed, float darkMix
) {
    // Crisp smooth galactic parallax drift (strictly circular dots at all speeds)
    vec2 flow = vec2(time * drift, sin(time * 0.22 + seed) * 0.008);
    vec2 p = (uv + flow + par) * asp * scale + seed * 7.1;
    vec2 id = floor(p);
    vec2 gv = fract(p) - 0.5;
    float rnd = hash21(id + seed * 13.7);
    if (rnd < density) return vec4(0.0);
    vec2 offs = (vec2(hash21(id + 31.1), hash21(id + 73.9)) - 0.5) * 0.68;
    // Isotropic true Euclidean distance in physical sky units (1.0 * px == 1 physical pixel!)
    vec2 dv = (gv - offs) / scale;
    float d = length(dv);
    float mag = fract(rnd * 97.3);

    // Razor-sharp 0.60px..1.30px circular diamond pinpoints (zero cotton-ball blur!)
    float rDot = mix(0.60, 1.30, 1.0 - mag) * px;
    float core = smoothstep(rDot + 0.62 * px, max(0.0, rDot - 0.35 * px), d);
    float tightHalo = exp(-d * d / max(rDot * rDot * 4.2, 0.0000005)) * 0.16;

    // Hairline 0.65px symmetric 4-point diamond glint on brightest 16% of background stars
    float glint = 0.0;
    if (mag < 0.16) {
        float gLen = rDot * 4.2;
        glint = (exp(-abs(dv.y) / (0.65 * px)) * exp(-abs(dv.x) / gLen)
               + exp(-abs(dv.x) / (0.65 * px)) * exp(-abs(dv.y) / gLen)) * 0.42;
    }
    float tw = 0.60 + 0.40 * sin(time * (2.2 + mag * 4.0) + rnd * 180.0);
    vec3 darkTint = mix(vec3(0.78, 0.91, 1.0), vec3(1.0, 0.94, 0.82), fract(rnd * 43.1));
    vec3 lightTint = mix(vec3(0.16, 0.24, 0.46), vec3(0.46, 0.30, 0.10), fract(rnd * 43.1));
    vec3 tint = mix(lightTint, darkTint, darkMix);
    float intensity = (core + tightHalo + glint) * tw * (0.50 + 0.50 * (1.0 - mag));
    return vec4(tint, intensity);
}

void nebulaPalette(float idx, out vec3 cA, out vec3 cB) {
    if (idx < 0.5) {
        cA = vec3(0.09, 0.62, 0.88);
        cB = vec3(0.48, 0.30, 0.90);
    } else if (idx < 1.5) {
        cA = vec3(0.10, 0.74, 0.52);
        cB = vec3(0.14, 0.58, 0.88);
    } else if (idx < 2.5) {
        cA = vec3(0.88, 0.24, 0.44);
        cB = vec3(0.80, 0.42, 0.16);
    } else if (idx < 3.5) {
        cA = vec3(0.12, 0.70, 0.64);
        cB = vec3(0.18, 0.62, 0.86);
    } else {
        cA = vec3(0.54, 0.60, 0.70);
        cB = vec3(0.40, 0.46, 0.56);
    }
}

// Smooth, clearly visible circular orbital float for each download star
vec2 liveStarPos(int i, vec4 sp, float aspect, float time, vec2 parallax, float errAmt) {
    float fi = float(i);
    float spd = 0.85 + mod(fi, 5.0) * 0.14;
    float amp = 0.015;
    vec2 orbit = vec2(
        sin(time * spd + fi * 1.93) * (amp / max(aspect, 1.0)),
        cos(time * (spd * 0.86) + fi * 2.41) * amp
    );
    vec2 tremor = errAmt > 0.01
        ? vec2(sin(time * 17.0 + fi * 3.1) / max(aspect, 1.0), cos(time * 19.3 + fi * 2.7)) * 0.006 * errAmt
        : vec2(0.0);
    return sp.xy + orbit + tremor + parallax * vec2(0.010 / max(aspect, 1.0), 0.010);
}

// Razor-sharp 1px shooting star / live data meteor streak
vec3 meteorStreak(vec2 uvAsp, float aspect, float px, float time, float period, float phaseOff, vec3 mCol) {
    float tShift = time + phaseOff;
    float cyc = floor(tShift / period);
    float ft = fract(tShift / period);
    float dur = 0.42;
    if (ft >= dur) return vec3(0.0);
    float mp = ft / dur;
    float fadeM = sin(mp * 3.14159265);
    float sx0 = 0.08 + hash21(vec2(cyc, 1.7 + phaseOff)) * 0.62;
    float sy0 = 0.74 + hash21(vec2(cyc, 4.3 + phaseOff)) * 0.20;
    vec2 mDir = normalize(vec2(0.92, -0.26));
    vec2 head = vec2(sx0 * aspect, sy0) + mDir * (mp * (1.28 + 0.32 * hash21(vec2(cyc, 9.1))));
    vec2 tail = head - mDir * (0.38 * (0.35 + 0.65 * fadeM));
    float mSegT = 0.0;
    float md = sdSegment(uvAsp, tail, head, mSegT);
    float mLine = smoothstep(1.15 * px, 0.15 * px, md) * pow(mSegT, 1.65) * fadeM;
    float mGlow = exp(-md * md / max(8.0 * px * px, 0.0000005)) * pow(mSegT, 2.0) * fadeM * 0.32;
    float mHead = smoothstep(2.0 * px, 0.3 * px, length(uvAsp - head)) * fadeM;
    return mCol * (mLine * 1.15 + mGlow + mHead * 1.65);
}

void main() {
    vec2 uv = v_uv;
    float aspect = clamp(u_aspect, 1.5, 10.0);
    vec2 asp = vec2(aspect, 1.0);
    vec2 uvAsp = uv * asp;
    // Exact native physical pixel unit (1.0 * px == 1 physical monitor pixel!)
    float px = 1.0 / max(u_res.y, 1.0);
    float dMix = smoothstep(0.0, 1.0, clamp(u_dark, 0.0, 1.0));

    vec3 nebA, nebB;
    nebulaPalette(u_accent, nebA, nebB);
    vec3 gold = vec3(0.961, 0.725, 0.259);
    vec3 goldHi = vec3(1.0, 0.945, 0.72);
    vec3 errCol = vec3(0.96, 0.22, 0.36);
    vec3 capCol = vec3(0.961, 0.620, 0.043);
    vec3 frostCol = vec3(0.54, 0.84, 1.0);

    // React cosmic palette dynamically to live app events
    if (u_error > 0.01) {
        nebA = mix(nebA, errCol, u_error * 0.74);
        nebB = mix(nebB, vec3(0.74, 0.10, 0.26), u_error * 0.78);
    }
    if (u_record > 0.02) {
        nebA = mix(nebA, gold, u_record * 0.80);
        nebB = mix(nebB, goldHi, u_record * 0.55);
    }
    if (u_capture > 0.5) {
        nebA = mix(nebA, capCol, 0.48);
    }
    if (u_frost > 0.05) {
        nebA = mix(nebA, frostCol, u_frost * 0.68);
        nebB = mix(nebB, vec3(0.32, 0.58, 0.85), u_frost * 0.68);
    }

    // 1. Crystal-Clear Deep Observatory Void + Crisp Ridged Aurora Silk Filaments (no muddy fog!)
    vec2 np = uv * vec2(aspect * 1.15, 2.25) + u_parallax * 0.04;
    float tNeb = u_time * (0.18 + u_speed * 0.20) * mix(1.0, 0.15, u_frost);
    float n1 = fbm(np + vec2(tNeb, -tNeb * 0.32));
    float n2 = fbm(np * 2.1 - vec2(tNeb * 0.85, tNeb * 0.40) + n1 * 1.45);
    float wave = sin(uv.x * 5.2 - u_time * 0.48) * 0.065 + (n1 - 0.5) * 0.12;
    float band = exp(-pow((uv.y - (0.48 + uv.x * 0.12 + wave)) * 4.2, 2.0));
    // Crisp high-contrast folded aurora curtain ridges (sharp optical silk, never blurry cloud mush!)
    float ridge1 = pow(clamp(1.0 - abs(n2 * 2.0 - 1.0), 0.0, 1.0), 5.5) * band;
    float ridge2 = pow(clamp(1.0 - abs(fbm(np * 3.1 + vec2(tNeb * 0.6, n2 * 1.3)) * 2.0 - 1.0), 0.0, 1.0), 6.5) * band;
    float auroraGain = 0.90 + u_speed * 0.45 + u_record * 0.45 + u_error * 0.32;

    vec3 bgDark = mix(vec3(0.016, 0.021, 0.042), vec3(0.032, 0.040, 0.074), smoothstep(0.0, 1.0, uv.y));
    if (u_error > 0.01) {
        bgDark = mix(bgDark, vec3(0.075, 0.018, 0.032), u_error * 0.45);
    }
    if (u_hc < 0.5) {
        vec3 nebTint = mix(nebA, nebB, clamp(uv.x * 0.85 + n1 * 0.25, 0.0, 1.0));
        bgDark += nebTint * (band * 0.055 + ridge1 * 0.16 + ridge2 * 0.12) * auroraGain;
        bgDark *= 0.84 + 0.16 * smoothstep(0.0, 0.28, uv.y);
    }

    vec3 bgLight = mix(vec3(0.950, 0.940, 0.914), vec3(0.984, 0.978, 0.962), smoothstep(0.0, 1.0, uv.y));
    if (u_hc < 0.5) {
        vec3 lightNeb = mix(vec3(0.84, 0.90, 0.96), mix(nebA, nebB, uv.x) * 0.42 + 0.58, 0.50);
        bgLight = mix(bgLight, lightNeb, clamp((band * 0.12 + ridge1 * 0.22 + ridge2 * 0.16) * auroraGain, 0.0, 0.42));
    }

    vec3 col = mix(bgLight, bgDark, dMix);

    // 2. Razor-Sharp 1px Celestial Coordinate Reticle + Counter-Rotating Astrolabe Rings + Radar Sweep
    vec2 cc = (uv - vec2(0.5, 0.52)) * asp;
    float cr = length(cc);
    vec3 gridCol = mix(vec3(0.24, 0.30, 0.46), vec3(0.68, 0.82, 1.0), dMix);
    if (u_error > 0.05) gridCol = mix(gridCol, errCol, u_error * 0.65);
    if (u_record > 0.05) gridCol = mix(gridCol, gold, u_record * 0.75);
    if (u_capture > 0.5) gridCol = mix(gridCol, capCol, 0.65);

    if (u_hc < 0.5) {
        // Subtle crisp 1px observatory equatorial meridian & declination chart grid
        float cell = 0.28;
        vec2 gMod = abs(fract((uvAsp - vec2(aspect * 0.5, 0.52)) / cell + 0.5) - 0.5) * cell;
        float chartLines = max(
            smoothstep(0.95 * px, 0.15 * px, gMod.x),
            smoothstep(0.95 * px, 0.15 * px, gMod.y)
        );
        // Crisp tiny '+' coordinate ticks at grid intersections
        float crossTick = (smoothstep(0.95 * px, 0.15 * px, gMod.x) * smoothstep(5.0 * px, 3.0 * px, gMod.y)
                         + smoothstep(0.95 * px, 0.15 * px, gMod.y) * smoothstep(5.0 * px, 3.0 * px, gMod.x));
        col = mix(col, gridCol, clamp(chartLines * 0.045 + crossTick * 0.11, 0.0, 0.22));
    }

    // Crisp 1px true-circle astrolabe rings & counter-rotating precision degree ticks
    float ring1 = smoothstep(1.05 * px, 0.15 * px, abs(cr - 0.35));
    float ring2 = smoothstep(1.05 * px, 0.15 * px, abs(cr - 0.72));
    float ring3 = smoothstep(1.05 * px, 0.15 * px, abs(cr - 1.16));
    float ring4 = smoothstep(1.05 * px, 0.15 * px, abs(cr - 1.62));
    float cAng = atan(cc.y, cc.x);
    float rotA = cAng - u_time * (0.14 + u_speed * 0.16) * mix(1.0, 0.1, u_frost);
    float rotB = cAng + u_time * (0.10 + u_speed * 0.12) * mix(1.0, 0.1, u_frost);
    float tickPhaseA = abs(fract(rotA * 60.0 / 6.2831853 + 0.5) - 0.5) / 60.0 * 6.2831853 * cr;
    float tickPhaseB = abs(fract(rotB * 72.0 / 6.2831853 + 0.5) - 0.5) / 72.0 * 6.2831853 * cr;
    float tickMask = smoothstep(0.95 * px, 0.15 * px, tickPhaseA) * smoothstep(0.022, 0.004, abs(cr - 0.72))
                   + smoothstep(0.95 * px, 0.15 * px, tickPhaseB) * smoothstep(0.022, 0.004, abs(cr - 1.16));
    float gridAlpha = (ring1 * 0.55 + ring2 * 0.85 + ring3 * 0.60 + ring4 * 0.35 + tickMask * 0.95) * 0.15;
    col = mix(col, gridCol, clamp(gridAlpha, 0.0, 0.38));

    // Crisp hairline sweeping telemetry radar beam
    if (u_hc < 0.5) {
        float sweepSpd = (0.65 + u_speed * 0.75 + u_capture * 0.85 + u_error * 1.10) * mix(1.0, 0.08, u_frost);
        float sweepAng = fract((cAng - u_time * sweepSpd) / 6.2831853);
        float beam = pow(clamp(1.0 - sweepAng * 5.6, 0.0, 1.0), 2.8) * smoothstep(1.26, 0.08, cr);
        // Razor-sharp 1px leading radar edge measured in exact pixel distance!
        float leadArcDist = sweepAng * 6.2831853 * cr;
        float leadLine = smoothstep(1.35 * px, 0.15 * px, leadArcDist) * smoothstep(1.20, 0.06, cr);
        vec3 sweepCol = nebA;
        if (u_capture > 0.5) sweepCol = capCol;
        if (u_error > 0.05) sweepCol = mix(sweepCol, errCol, u_error);
        if (u_record > 0.05) sweepCol = mix(sweepCol, goldHi, u_record);
        float beamStr = (0.08 + u_speed * 0.05 + u_capture * 0.11 + u_error * 0.10);
        col = mix(mix(col, sweepCol, clamp(beam * beamStr * 0.8 + leadLine * 0.35, 0.0, 0.32)),
                  col + sweepCol * (beam * beamStr + leadLine * 0.38), dMix);
    }

    // 3. Three Razor-Sharp True-Circle Parallax Pinpoint Star Layers (gliding cleanly, NEVER stretched!)
    if (u_hc < 0.5) {
        float sMult = mix(1.0 + u_speed * 2.2, 0.12, u_frost);
        vec4 sfFar  = pinpointStars(uv, asp, px, 24.0, 0.78, 0.008 * sMult, u_parallax * 0.007, u_time, 1.3, dMix);
        vec4 sfMid  = pinpointStars(uv, asp, px, 14.0, 0.81, 0.017 * sMult, u_parallax * 0.015, u_time, 5.7, dMix);
        vec4 sfNear = pinpointStars(uv, asp, px,  8.5, 0.87, 0.030 * sMult, u_parallax * 0.024, u_time, 11.2, dMix);
        float wFar = sfFar.a * 0.58;
        float wMid = sfMid.a * 0.86;
        float wNear = sfNear.a;
        vec3 sfAdd = sfFar.rgb * wFar + sfMid.rgb * wMid + sfNear.rgb * wNear;
        float sfTotalA = wFar + wMid + wNear;
        vec3 sfLightCol = sfTotalA > 0.001 ? sfAdd / sfTotalA : vec3(0.18, 0.26, 0.48);
        vec3 colLightSf = mix(col, sfLightCol, clamp(sfTotalA * 0.68, 0.0, 0.86));
        vec3 colDarkSf = col + sfAdd;
        col = mix(colLightSf, colDarkSf, dMix);
    }

    // Speed Record Champagne Gold Cosmic Shockwave expanding across the starfield
    if (u_record > 0.02 && u_hc < 0.5) {
        float sr = (1.0 - clamp(u_record, 0.0, 1.0)) * 2.4;
        float sRing = smoothstep(3.2 * px, 0.4 * px, abs(cr - sr)) * u_record;
        float sHalo = exp(-pow((cr - sr) * 26.0, 2.0)) * u_record * 0.38;
        col = mix(mix(col, gold, clamp((sRing + sHalo) * 0.55, 0.0, 0.65)), col + goldHi * (sRing * 0.95 + sHalo), dMix);
    }

    // 4. Dual Staggered Razor-Sharp 1px Shooting Stars / Live Data Meteors
    if (u_hc < 0.5) {
        float mRate = mix(1.0 + u_speed * 0.60, 0.20, u_frost);
        vec3 mCol1 = mix(vec3(0.18, 0.46, 0.80), mix(vec3(0.86, 0.97, 1.0), goldHi, u_record * 0.8), dMix);
        vec3 mCol2 = mix(vec3(0.45, 0.24, 0.72), mix(nebA * 0.5 + 0.5, errCol, u_error * 0.75), dMix);
        vec3 met = meteorStreak(uvAsp, aspect, px, u_time * mRate, 2.5, 0.4, mCol1)
                 + meteorStreak(uvAsp, aspect, px, u_time * mRate, 3.7, 2.0, mCol2);
        col = mix(mix(col, mCol1, clamp(length(met) * 0.55, 0.0, 0.85)), col + met, dMix);
    }

    // 5. Razor-Sharp 1px Constellation Filaments + Crisp Luminous Data Packets
    for (int i = 0; i < 47; i++) {
        if (i + 1 >= u_star_count) break;
        vec4 a = u_star_pos[i];
        vec4 b = u_star_pos[i + 1];
        if (abs(floor(a.w) - floor(b.w)) < 0.5) {
            vec2 pa = liveStarPos(i, a, aspect, u_time, u_parallax, u_error) * asp;
            vec2 pb = liveStarPos(i + 1, b, aspect, u_time, u_parallax, u_error) * asp;
            float segT = 0.0;
            float d = sdSegment(uvAsp, pa, pb, segT);
            float line = smoothstep(1.05 * px, 0.15 * px, d);
            float dimF = min(u_star_col[i].w, u_star_col[i + 1].w);

            float pSpeed = (0.55 + u_speed * 0.85) * mix(1.0, 0.15, u_frost);
            float pulsePos = fract(u_time * pSpeed + float(i) * 0.29);
            float dTail = pulsePos - segT;
            float packet = (dTail >= 0.0 && dTail < 0.24)
                ? exp(-dTail * 16.0) * smoothstep(0.0, 0.05, segT) * smoothstep(1.0, 0.95, segT)
                : 0.0;
            float headGlow = exp(-pow((segT - pulsePos) * 32.0, 2.0)) * smoothstep(0.0, 0.05, segT) * smoothstep(1.0, 0.95, segT);
            float pulseLine = smoothstep(1.8 * px, 0.2 * px, d) * (packet * 0.90 + headGlow * 1.25);

            vec3 lc = mix(vec3(0.24, 0.32, 0.52), vec3(0.64, 0.82, 1.0), dMix);
            vec3 pc = mix(u_star_col[i].rgb, vec3(1.0), 0.60 * dMix);
            if (u_error > 0.05) {
                float flick = 0.65 + 0.35 * sin(u_time * 16.0 + float(i) * 1.7);
                lc = mix(lc, errCol, u_error * 0.45);
                pc = mix(pc, errCol * flick, u_error * 0.78);
            }
            if (u_record > 0.05) pc = mix(pc, goldHi, u_record * 0.85);
            col = mix(col, lc, line * (0.28 + 0.14 * dMix) * dimF);
            col = mix(mix(col, pc, clamp(pulseLine * 0.75 * dimF, 0.0, 1.0)), col + pc * pulseLine * 1.15 * dimF, dMix);
        }
    }

    // 6. Ultra-Sharp Jewel Download Stars (Crisp Diamond Nucleus + 0.8px JWST Diffraction Needles)
    for (int i = 0; i < 48; i++) {
        if (i >= u_star_count) break;
        vec4 sp = u_star_pos[i];
        vec4 sc = u_star_col[i];
        vec2 liveP = liveStarPos(i, sp, aspect, u_time, u_parallax, u_error);
        vec2 d = (uv - liveP) * asp;
        float dist = length(d);

        float baseBright = sc.w;
        bool isSpotlight = baseBright > 1.2;
        // Subtle cursor-proximity brightening ONLY when the cursor is inside the Star Map sky
        // (kept strictly separate from `isSpotlight` so hovering never falsifies sonar pings!).
        float curProx = 0.0;
        if (u_cursor.x >= 0.0 && u_cursor.y >= 0.0) {
            vec2 curUv = vec2(u_cursor.x, 1.0 - u_cursor.y);
            float curDist = length((curUv - liveP) * asp);
            curProx = exp(-curDist * curDist * 9.0) * 0.28 * (1.0 - u_hc);
        }
        float bright = baseBright + curProx;
        float twinkle = 0.82 + 0.18 * sin(u_time * (3.0 + mod(float(i), 5.0) * 0.65) + float(i) * 2.17);
        float boost = isSpotlight ? 1.22 : 1.0;

        // Razor-sharp physical pixel diamond nucleus + tight optical Airy halo (zero hazy fog!)
        float rCore = (1.55 + sp.z * 2.35) * px * boost;
        float core = smoothstep(rCore + 0.75 * px, max(0.0, rCore - 0.50 * px), dist) * bright;
        float tightHalo = exp(-dist * dist / max(rCore * rCore * 8.0, 0.0000005)) * 0.56 * bright * twinkle;
        float softAura  = exp(-dist * dist / max(rCore * rCore * 30.0, 0.0000005)) * 0.09 * bright * twinkle;

        // Razor-thin 0.78px 4-point + 45° JWST optical diffraction needles
        float spikeBreath = 0.88 + 0.22 * twinkle + u_speed * 0.18;
        float spikeLen = rCore * (7.5 + sp.z * 6.5) * boost * spikeBreath;
        float spikeThin = 0.78 * px;
        float spX = exp(-abs(d.y) / spikeThin) * exp(-abs(d.x) / spikeLen);
        float spY = exp(-abs(d.x) / spikeThin) * exp(-abs(d.y) / spikeLen);
        vec2 d45 = vec2(d.x + d.y, d.x - d.y) * 0.70710678;
        float diagLen = spikeLen * 0.44;
        float spDiag = (exp(-abs(d45.y) / (0.72 * px)) * exp(-abs(d45.x) / diagLen)
                      + exp(-abs(d45.x) / (0.72 * px)) * exp(-abs(d45.y) / diagLen)) * 0.36 * smoothstep(0.45, 0.9, sp.z);
        float spikes = (spX + spY + spDiag) * 0.90 * bright * twinkle;

        vec3 starRgb = u_record > 0.05 ? mix(sc.rgb, goldHi, u_record * 0.45) : sc.rgb;
        vec3 darkStar = col + starRgb * (tightHalo + softAura + spikes * 0.95);
        darkStar = mix(darkStar, mix(starRgb, vec3(1.0), 0.86), clamp(core, 0.0, 1.0));
        float pin = smoothstep(rCore * 0.62 + 0.4 * px, 0.0, dist) * bright;
        darkStar += vec3(0.48) * pin;

        vec3 lightStar = mix(col, starRgb, clamp(tightHalo * 0.55 + spikes * 0.52, 0.0, 0.88));
        lightStar = mix(lightStar, mix(starRgb, vec3(0.08, 0.10, 0.18), 0.25), clamp(core, 0.0, 1.0));

        col = mix(lightStar, darkStar, dMix);

        // Razor-sharp 1px concentric true-circle sonar ping ripples on spotlighted / record stars
        if (isSpotlight) {
            for (int rIdx = 0; rIdx < 2; rIdx++) {
                float pulse = fract(u_time * (0.95 + u_speed * 0.35) + float(rIdx) * 0.5);
                float pr = rCore * 1.8 + pulse * 0.135;
                float ring = smoothstep(1.15 * px, 0.15 * px, abs(dist - pr)) * pow(1.0 - pulse, 1.25);
                vec3 rc = mix(starRgb, vec3(1.0), 0.58 * dMix);
                col = mix(mix(col, rc, clamp(ring * 0.80, 0.0, 1.0)), col + rc * ring * 1.15, dMix);
            }
        }
    }

    // Exact 1px-antialiased rounded-corner SDF mask in display-aspect space (`vec2(aspect, 1.0)`)
    // so corners stay mathematically circular at any resize/HiDPI/debounce state without FemtoVG clip caching.
    vec2 boxSize = vec2(aspect, 1.0);
    vec2 halfBox = 0.5 * boxSize;
    float cornerR = clamp(u_corner_frac, 0.0, 0.5);
    vec2 q = abs(v_uv * boxSize - halfBox) - (halfBox - vec2(cornerR));
    float sdBox = length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - cornerR;
    float aa = max(0.85 * px, 0.001);
    float cornerAlpha = smoothstep(aa, -aa, sdBox);

    fragColor = vec4(clamp(col, 0.0, 1.0), cornerAlpha);
}
"#;

// ═══════════════════════════════════════════════════════════════════════════
// LAYER 3: AFTER-RENDERING GPU TRANSIENT PARTICLE & FX OVERLAY
// ═══════════════════════════════════════════════════════════════════════════
const OVERLAY_FS: &str = r#"
in vec2 v_uv;
out vec4 fragColor;

uniform vec2 u_res;
uniform float u_time;
uniform float u_dark;

// Warp-in streak
uniform float u_warp_p; // <0 inactive, 0..1 active
uniform vec2 u_warp_from;
uniform vec2 u_warp_to;
uniform vec3 u_warp_rgb;

// Completion supernova Bezier orb arc
uniform float u_sup_p; // <0 inactive, 0..1 active
uniform vec2 u_sup_from;
uniform vec2 u_sup_to;
uniform vec3 u_sup_rgb;

// Record gold shockwave + bokeh sparks
uniform float u_rec_p; // <0 inactive, 0..1 active
uniform vec2 u_rec_origin;

// Paste portal ripple
uniform float u_port_p; // <0 inactive, 0..1 active
uniform vec2 u_port_origin;

// Magnetic cursor dust
uniform float u_drag;
uniform vec2 u_cursor;

vec2 quadBezier(vec2 a, vec2 c, vec2 b, float t) {
    float u = 1.0 - t;
    return u * u * a + 2.0 * u * t * c + t * t * b;
}

float hash11(float n) {
    return fract(sin(n * 127.1) * 43758.5453123);
}

vec4 overlayAccum(vec4 acc, vec3 darkRgb, vec3 lightRgb, float a, float dMix) {
    a = clamp(a, 0.0, 1.0);
    // Pure additive optical light in Dark mode (alpha 0 adds luminescence without darkening UI beneath)
    vec4 darkOut = vec4(acc.rgb + darkRgb * a, acc.a);
    vec4 lightOut = vec4(lightRgb * a + acc.rgb * (1.0 - a), a + acc.a * (1.0 - a));
    return mix(lightOut, darkOut, dMix);
}

void main() {
    // Flip Y because UI normalized coords have y=0 at top, GL v_uv has y=0 at bottom
    vec2 uv = vec2(v_uv.x, 1.0 - v_uv.y);
    float aspect = u_res.x / max(u_res.y, 1.0);
    vec2 asp = vec2(aspect, 1.0);
    float dMix = smoothstep(0.0, 1.0, clamp(u_dark, 0.0, 1.0));

    // Premultiplied RGBA accumulator matching glBlendFuncSeparate(ONE, ONE_MINUS_SRC_ALPHA, ...)
    vec4 acc = vec4(0.0);

    // 1. Warp-In Light Streak (Omnibox -> New Transfer Row)
    if (u_warp_p >= 0.0 && u_warp_p <= 1.0) {
        float t = u_warp_p;
        vec2 ctrl = mix(u_warp_from, u_warp_to, 0.5) + vec2(0.06, -0.05);
        vec3 warpLight = clamp(u_warp_rgb * 0.62, 0.0, 1.0);
        for (int s = 0; s < 10; s++) {
            float st = clamp(t - float(s) * 0.022, 0.0, 1.0);
            vec2 pt = quadBezier(u_warp_from, ctrl, u_warp_to, st);
            float d = length((uv - pt) * asp);
            float w = (1.0 - float(s) / 10.0) * (1.0 - smoothstep(0.82, 1.0, t));
            float rad = 0.012 * (0.4 + 0.6 * w);
            float g = exp(-d * d / (rad * rad)) * w;
            acc = overlayAccum(
                acc,
                mix(u_warp_rgb, vec3(1.0), 0.55 * w),
                mix(warpLight, vec3(0.04, 0.28, 0.56), 0.35 * w),
                g * 0.88,
                dMix
            );
        }
    }

    // 2. Supernova Completion Orb Arc (Completed Row -> Universe Rail Icon)
    if (u_sup_p >= 0.0 && u_sup_p <= 1.0) {
        float t = u_sup_p;
        // Ease-in-out cubic along a soaring arc
        float et = t < 0.5 ? 4.0 * t * t * t : 1.0 - pow(-2.0 * t + 2.0, 3.0) * 0.5;
        vec2 ctrl = vec2(mix(u_sup_from.x, u_sup_to.x, 0.45), min(u_sup_from.y, u_sup_to.y) - 0.18);
        float fadeEnd = 1.0 - smoothstep(0.86, 1.0, t);

        // Luminous tapered comet tail (18 samples shifting Category -> Orchid)
        vec3 orchidDark = vec3(0.910, 0.475, 0.976);
        vec3 orchidLight = vec3(0.620, 0.110, 0.720);
        vec3 supLight = clamp(u_sup_rgb * 0.64, 0.0, 1.0);
        for (int s = 0; s < 18; s++) {
            float frac = float(s) / 18.0;
            float st = clamp(et - frac * 0.24, 0.0, 1.0);
            vec2 pt = quadBezier(u_sup_from, ctrl, u_sup_to, st);
            float d = length((uv - pt) * asp);
            float decay = pow(1.0 - frac, 1.45);
            float rad = 0.015 * (0.28 + 0.72 * decay);
            float glow = exp(-d * d / (rad * rad)) * decay * fadeEnd;
            vec3 tailDark = mix(mix(u_sup_rgb, orchidDark, frac * 0.85), vec3(1.0), 0.68 * decay);
            vec3 tailLight = mix(supLight, orchidLight, frac * 0.85);
            acc = overlayAccum(acc, tailDark, tailLight, glow * 0.92, dMix);
        }

        // Crisp 4-point star flare on the comet head itself
        vec2 headPt = quadBezier(u_sup_from, ctrl, u_sup_to, et);
        vec2 hd = (uv - headPt) * asp;
        float hdist = length(hd);
        float headCore = exp(-hdist * hdist / 0.00014) * fadeEnd;
        float spX = exp(-abs(hd.y) / 0.0024) * exp(-abs(hd.x) / 0.055);
        float spY = exp(-abs(hd.x) / 0.0024) * exp(-abs(hd.y) / 0.055);
        float flare = (spX + spY) * 0.95 * fadeEnd;
        acc = overlayAccum(
            acc,
            vec3(0.94, 0.99, 1.0),
            mix(supLight, vec3(0.06, 0.16, 0.44), 0.45),
            clamp(headCore + flare * 0.85, 0.0, 1.0),
            dMix
        );

        // Initial flash at row (t < 0.28)
        if (t < 0.28) {
            float ft = t / 0.28;
            float d0 = length((uv - u_sup_from) * asp);
            float ring0 = exp(-pow((d0 - ft * 0.11) * 72.0, 2.0)) * (1.0 - ft);
            acc = overlayAccum(acc, vec3(1.0, 0.98, 1.0), supLight, ring0 * 0.90, dMix);
        }

        // Arrival burst ring at Universe rail icon (t > 0.72)
        if (t > 0.72) {
            float ft = (t - 0.72) / 0.28;
            float d1 = length((uv - u_sup_to) * asp);
            float ring1 = exp(-pow((d1 - ft * 0.08) * 85.0, 2.0)) * (1.0 - ft);
            acc = overlayAccum(
                acc,
                mix(u_sup_rgb, vec3(1.0), 0.6),
                mix(supLight, orchidLight, 0.5),
                ring1 * 0.94,
                dMix
            );
        }
    }

    // 3. Champagne Gold Speed Record Optical Shockwave + 32 Pinpoint Star-Glint Sparks
    if (u_rec_p >= 0.0 && u_rec_p <= 1.0) {
        float t = u_rec_p;
        vec3 goldDark = vec3(0.961, 0.725, 0.259);
        vec3 goldHiDark = vec3(1.0, 0.955, 0.76);
        vec3 goldLight = vec3(0.745, 0.470, 0.045);
        vec3 goldHiLight = vec3(0.880, 0.590, 0.085);
        float d = length((uv - u_rec_origin) * asp);
        float fade = pow(1.0 - t, 1.15);
        // Razor-sharp optical dual refraction ring with soft viewport-edge containment
        float edgeVignette = smoothstep(0.0, 0.04, uv.x) * smoothstep(1.0, 0.96, uv.x)
            * smoothstep(0.0, 0.04, uv.y) * smoothstep(1.0, 0.96, uv.y);
        float ringR = 0.06 + t * 0.78;
        float shockMain = exp(-pow((d - ringR) * 84.0, 2.0)) * fade * edgeVignette;
        float shockInner = exp(-pow((d - ringR * 0.84) * 125.0, 2.0)) * fade * 0.45 * edgeVignette;
        float shockGlow = exp(-pow((d - ringR) * 28.0, 2.0)) * fade * 0.14 * edgeVignette;
        acc = overlayAccum(acc, goldDark, goldLight, shockGlow, dMix);
        acc = overlayAccum(acc, goldHiDark, goldHiLight, clamp(shockMain * 0.92 + shockInner * 0.65, 0.0, 1.0), dMix);

        for (int i = 0; i < 32; i++) {
            float fi = float(i);
            float ang = (fi / 32.0) * 6.2831853 + hash11(fi) * 0.28;
            float spd = 0.12 + hash11(fi + 13.7) * 0.30;
            vec2 dir = vec2(cos(ang), sin(ang));
            vec2 pos = u_rec_origin + (dir * spd * (1.0 - pow(1.0 - t, 2.1)) + vec2(0.0, t * t * 0.045)) / asp;
            vec2 sd = (uv - pos) * asp;
            float pd = length(sd);
            float sFade = 1.0 - smoothstep(0.50, 1.0, t);
            float pr = 0.0038 * (1.0 - t * 0.55);
            float spark = exp(-pd * pd / max(pr * pr, 0.000004)) * sFade;
            float glint = (exp(-abs(sd.y) / 0.0012) * exp(-abs(sd.x) / 0.014)
                         + exp(-abs(sd.x) / 0.0012) * exp(-abs(sd.y) / 0.014)) * 0.55 * sFade;
            bool isHi = mod(fi, 3.0) < 1.0;
            acc = overlayAccum(
                acc,
                isHi ? goldHiDark : goldDark,
                isHi ? goldHiLight : goldLight,
                clamp(spark * 0.96 + glint * 0.85, 0.0, 1.0),
                dMix
            );
        }
    }

    // 4. Paste Portal Ripple
    if (u_port_p >= 0.0 && u_port_p <= 1.0) {
        float t = u_port_p;
        float d = length((uv - u_port_origin) * asp);
        float ring = exp(-pow((d - t * 0.55) * 32.0, 2.0)) * (1.0 - t);
        vec3 pcDark = mix(vec3(0.133, 0.827, 0.933), vec3(0.910, 0.475, 0.976), t);
        vec3 pcLight = mix(vec3(0.025, 0.490, 0.650), vec3(0.620, 0.110, 0.720), t);
        acc = overlayAccum(acc, pcDark, pcLight, ring * 0.84, dMix);
    }

    // 5. Magnetic Drag Field Particles
    if (u_drag > 0.02) {
        for (int i = 0; i < 16; i++) {
            float fi = float(i);
            float ang = (fi / 16.0) * 6.2831853 + u_time * 0.7;
            float pull = fract(u_time * 0.6 + fi * 0.17);
            float rad = mix(0.28, 0.02, pull);
            vec2 pos = u_cursor + vec2(cos(ang), sin(ang)) * rad / asp;
            float pd = length((uv - pos) * asp);
            float g = exp(-pd * pd / 0.00008) * u_drag * sin(pull * 3.14159);
            acc = overlayAccum(acc, vec3(0.22, 0.85, 0.96), vec3(0.03, 0.46, 0.66), g * 0.82, dMix);
        }
    }

    fragColor = vec4(clamp(acc.rgb, 0.0, 1.0), clamp(acc.a, 0.0, 1.0));
}
"#;

fn compute_satellites_uniforms(scene: &VisualSceneState) -> (i32, [f32; 32], [f32; 32]) {
    let mut pos = [0.0f32; 32];
    let mut col = [0.0f32; 32];
    let count = scene.satellites.len().min(8);
    for (i, sat) in scene.satellites.iter().take(8).enumerate() {
        let speed_mult = 0.65 + scene.speed_norm * 0.85 + (i as f32) * 0.16;
        let ang = scene.time_secs * speed_mult + sat.phase_offset;
        let orbit_rx = 0.67 + (i % 3) as f32 * 0.085;
        let orbit_ry = orbit_rx * 0.42;
        let tilt = (i as f32 - 2.0) * 0.38;
        let lx = ang.cos() * orbit_rx;
        let ly = ang.sin() * orbit_ry;
        let sx = lx * tilt.cos() - ly * tilt.sin();
        let sy = lx * tilt.sin() + ly * tilt.cos();
        let sz = ang.sin(); // -1 behind core, +1 in front
        let sr = 0.036 + sat.share.clamp(0.05, 1.0) * 0.042;
        pos[i * 4] = sx;
        pos[i * 4 + 1] = sy;
        pos[i * 4 + 2] = sz;
        pos[i * 4 + 3] = sr;

        let flag = if sat.error {
            2.0
        } else if sat.seeding {
            1.0
        } else if sat.extracting {
            3.0
        } else {
            0.0
        };
        let rgb = adapt_rgb_for_light_mode(sat.category_rgb, scene.dark_blend);
        col[i * 4] = rgb[0];
        col[i * 4 + 1] = rgb[1];
        col[i * 4 + 2] = rgb[2];
        col[i * 4 + 3] = flag;
    }
    (count as i32, pos, col)
}

unsafe fn render_all_fbo_canvases(
    res: &GlResources,
    scene: &VisualSceneState,
    render_starmap: bool,
) {
    let gl = &res.gl;
    unsafe {
        gl.disable(glow::DEPTH_TEST);
        gl.disable(glow::CULL_FACE);
        gl.disable(glow::SCISSOR_TEST);
        gl.disable(glow::STENCIL_TEST);
        gl.disable(glow::BLEND);
        gl.color_mask(true, true, true, true);
        gl.bind_vertex_array(Some(res.vao));

        // 1. Aether Core FBO
        gl.bind_framebuffer(glow::FRAMEBUFFER, Some(res.core_target.fbo));
        gl.viewport(
            0,
            0,
            res.core_target.width as i32,
            res.core_target.height as i32,
        );
        gl.clear_color(0.0, 0.0, 0.0, 0.0);
        gl.clear(glow::COLOR_BUFFER_BIT);
        gl.use_program(Some(res.prog_core));
        let uc = &res.u_core;
        gl.uniform_1_f32(uc.u_time.as_ref(), scene.time_secs);
        gl.uniform_1_f32(uc.u_speed.as_ref(), scene.speed_norm);
        gl.uniform_1_f32(uc.u_dark.as_ref(), scene.dark_blend);
        gl.uniform_1_f32(
            uc.u_hc.as_ref(),
            if scene.high_contrast { 1.0 } else { 0.0 },
        );
        gl.uniform_1_f32(uc.u_record.as_ref(), scene.record_flare);
        gl.uniform_1_f32(uc.u_frost.as_ref(), scene.frost_amount);
        gl.uniform_1_f32(
            uc.u_capture.as_ref(),
            if scene.capture_active { 1.0 } else { 0.0 },
        );
        gl.uniform_1_f32(uc.u_capture_prog.as_ref(), scene.capture_progress);
        gl.uniform_1_f32(uc.u_offline.as_ref(), if scene.offline { 1.0 } else { 0.0 });
        gl.uniform_1_f32(uc.u_error.as_ref(), scene.error_blend);
        gl.uniform_1_f32(uc.u_error_agitation.as_ref(), scene.error_agitation);
        gl.uniform_1_f32(uc.u_accent.as_ref(), scene.accent_index as f32);
        let (sat_cnt, sat_pos, sat_col) = compute_satellites_uniforms(scene);
        gl.uniform_1_i32(uc.u_sat_count.as_ref(), sat_cnt);
        gl.uniform_4_f32_slice(uc.u_sat_pos.as_ref(), &sat_pos);
        gl.uniform_4_f32_slice(uc.u_sat_col.as_ref(), &sat_col);
        gl.draw_arrays(glow::TRIANGLES, 0, 3);

        // 2. Velocity Waveform FBO
        gl.bind_framebuffer(glow::FRAMEBUFFER, Some(res.waveform_target.fbo));
        gl.viewport(
            0,
            0,
            res.waveform_target.width as i32,
            res.waveform_target.height as i32,
        );
        gl.clear_color(0.0, 0.0, 0.0, 0.0);
        gl.clear(glow::COLOR_BUFFER_BIT);
        gl.use_program(Some(res.prog_waveform));
        let uw = &res.u_wave;
        let peak_safe = if scene.peak_speed_bps.is_finite() && scene.peak_speed_bps > 0.0 {
            scene.peak_speed_bps
        } else {
            0.0
        };
        let max_v = scene
            .speed_samples
            .iter()
            .copied()
            .filter(|v| v.is_finite() && *v > 0.0)
            .fold(0.0f32, f32::max)
            .max(peak_safe)
            .max(1.0);
        let mut norm_samples = [0.0f32; 60];
        let src_len = scene.speed_samples.len();
        for (i, dst) in norm_samples.iter_mut().enumerate() {
            let v = if src_len == 0 {
                0.0
            } else {
                let idx = (i * src_len) / 60;
                let raw = scene.speed_samples[idx.min(src_len - 1)];
                if raw.is_finite() && raw > 0.0 {
                    raw
                } else {
                    0.0
                }
            };
            *dst = (v / max_v).clamp(0.0, 1.0);
        }
        gl.uniform_1_f32(uw.u_time.as_ref(), scene.time_secs);
        gl.uniform_1_f32(uw.u_dark.as_ref(), scene.dark_blend);
        gl.uniform_1_f32(
            uw.u_hc.as_ref(),
            if scene.high_contrast { 1.0 } else { 0.0 },
        );
        gl.uniform_1_f32(
            uw.u_aspect.as_ref(),
            if scene.waveform_aspect.is_finite() && scene.waveform_aspect >= 1.2 {
                scene.waveform_aspect.clamp(1.2, 28.0)
            } else {
                res.waveform_target.width as f32 / res.waveform_target.height.max(1) as f32
            },
        );
        gl.uniform_1_f32(uw.u_record.as_ref(), scene.record_flare);
        gl.uniform_1_f32(uw.u_error.as_ref(), scene.error_blend);
        gl.uniform_1_f32(uw.u_accent.as_ref(), scene.accent_index as f32);
        gl.uniform_1_f32(uw.u_peak_norm.as_ref(), (peak_safe / max_v).clamp(0.0, 1.0));
        gl.uniform_1_f32_slice(uw.u_samples.as_ref(), &norm_samples);
        gl.draw_arrays(glow::TRIANGLES, 0, 3);

        // 3. Universe Constellation Star Map FBO (rendered on demand when Universe sky is visible)
        if render_starmap {
            gl.bind_framebuffer(glow::FRAMEBUFFER, Some(res.starmap_target.fbo));
            gl.viewport(
                0,
                0,
                res.starmap_target.width as i32,
                res.starmap_target.height as i32,
            );
            gl.clear_color(0.0, 0.0, 0.0, 0.0);
            gl.clear(glow::COLOR_BUFFER_BIT);
            gl.use_program(Some(res.prog_starmap));
            let us = &res.u_star;
            let scnt = scene.stars.len().min(48);
            let mut spos = [0.0f32; 48 * 4];
            let mut scol = [0.0f32; 48 * 4];
            for (i, st) in scene.stars.iter().take(48).enumerate() {
                spos[i * 4] = st.x;
                spos[i * 4 + 1] = 1.0 - st.y;
                spos[i * 4 + 2] = st.size;
                spos[i * 4 + 3] = st.cluster as f32;
                let rgb = if st.is_record {
                    let dk = crate::motion::tokens::GOLD_DARK;
                    let lt = crate::motion::tokens::GOLD_LIGHT;
                    let d = scene.dark_blend.clamp(0.0, 1.0);
                    [
                        lt[0] + (dk[0] - lt[0]) * d,
                        lt[1] + (dk[1] - lt[1]) * d,
                        lt[2] + (dk[2] - lt[2]) * d,
                    ]
                } else {
                    adapt_rgb_for_light_mode(st.rgb, scene.dark_blend)
                };
                scol[i * 4] = rgb[0];
                scol[i * 4 + 1] = rgb[1];
                scol[i * 4 + 2] = rgb[2];
                scol[i * 4 + 3] = if st.highlighted {
                    1.35
                } else if st.dimmed {
                    0.18
                } else {
                    1.0
                };
            }
            gl.uniform_2_f32(
                us.u_res.as_ref(),
                res.starmap_target.width as f32,
                res.starmap_target.height as f32,
            );
            gl.uniform_1_f32(us.u_aspect.as_ref(), scene.starmap_aspect.clamp(1.5, 10.0));
            let corner_frac = (crate::motion::tokens::RADIUS_LG - 1.0).max(0.0)
                / scene.starmap_logical_h.max(120.0);
            gl.uniform_1_f32(us.u_corner_frac.as_ref(), corner_frac);
            gl.uniform_1_f32(us.u_time.as_ref(), scene.time_secs);
            gl.uniform_1_f32(us.u_dark.as_ref(), scene.dark_blend);
            gl.uniform_1_f32(
                us.u_hc.as_ref(),
                if scene.high_contrast { 1.0 } else { 0.0 },
            );
            gl.uniform_1_f32(us.u_accent.as_ref(), scene.accent_index as f32);
            gl.uniform_1_f32(us.u_speed.as_ref(), scene.speed_norm);
            gl.uniform_1_f32(us.u_record.as_ref(), scene.record_flare);
            gl.uniform_1_f32(us.u_error.as_ref(), scene.error_blend);
            gl.uniform_1_f32(us.u_frost.as_ref(), scene.frost_amount);
            gl.uniform_1_f32(
                us.u_capture.as_ref(),
                if scene.capture_active { 1.0 } else { 0.0 },
            );
            gl.uniform_2_f32(
                us.u_parallax.as_ref(),
                scene.cursor_parallax[0],
                scene.cursor_parallax[1],
            );
            gl.uniform_2_f32(
                us.u_cursor.as_ref(),
                scene.starmap_cursor_uv[0],
                scene.starmap_cursor_uv[1],
            );
            gl.uniform_1_i32(us.u_star_count.as_ref(), scnt as i32);
            gl.uniform_4_f32_slice(us.u_star_pos.as_ref(), &spos);
            gl.uniform_4_f32_slice(us.u_star_col.as_ref(), &scol);
            gl.draw_arrays(glow::TRIANGLES, 0, 3);
        }
    }
}

unsafe fn render_atmosphere_underlay(
    res: &GlResources,
    saved: &SavedGlState,
    scene: &VisualSceneState,
) {
    let gl = &res.gl;
    unsafe {
        let fbo = NonZeroU32::new(saved.draw_fbo as u32).map(glow::NativeFramebuffer);
        gl.bind_framebuffer(glow::FRAMEBUFFER, fbo);
        gl.viewport(
            saved.viewport[0],
            saved.viewport[1],
            saved.viewport[2],
            saved.viewport[3],
        );
        gl.disable(glow::DEPTH_TEST);
        gl.disable(glow::CULL_FACE);
        gl.disable(glow::SCISSOR_TEST);
        gl.disable(glow::STENCIL_TEST);
        gl.disable(glow::BLEND);
        gl.color_mask(true, true, true, true);
        gl.bind_vertex_array(Some(res.vao));
        gl.use_program(Some(res.prog_atmosphere));
        let ua = &res.u_atmo;
        gl.uniform_2_f32(
            ua.u_res.as_ref(),
            saved.viewport[2].max(1) as f32,
            saved.viewport[3].max(1) as f32,
        );
        gl.uniform_1_f32(ua.u_time.as_ref(), scene.time_secs);
        gl.uniform_1_f32(ua.u_speed.as_ref(), scene.speed_norm);
        gl.uniform_1_f32(ua.u_dark.as_ref(), scene.dark_blend);
        gl.uniform_1_f32(ua.u_record.as_ref(), scene.record_flare);
        gl.uniform_1_f32(ua.u_frost.as_ref(), scene.frost_amount);
        gl.uniform_1_f32(ua.u_focus.as_ref(), scene.focus_blend);
        gl.uniform_1_f32(ua.u_error.as_ref(), scene.error_blend);
        gl.uniform_2_f32(
            ua.u_orb_center.as_ref(),
            scene.orb_center[0],
            scene.orb_center[1],
        );
        gl.uniform_2_f32(
            ua.u_parallax.as_ref(),
            scene.cursor_parallax[0],
            scene.cursor_parallax[1],
        );
        gl.uniform_2_f32(
            ua.u_mouse.as_ref(),
            scene.overlay.cursor_norm[0],
            scene.overlay.cursor_norm[1],
        );
        gl.uniform_1_f32(ua.u_accent.as_ref(), scene.accent_index as f32);
        gl.uniform_1_f32(ua.u_glow.as_ref(), scene.glow_scale);
        gl.draw_arrays(glow::TRIANGLES, 0, 3);
    }
}

unsafe fn render_particle_overlay(
    res: &GlResources,
    saved: &SavedGlState,
    scene: &VisualSceneState,
) {
    let fx = &scene.overlay;
    if !fx.warp_active
        && !fx.supernova_active
        && !fx.record_burst_active
        && !fx.portal_active
        && fx.magnetic_drag <= 0.02
    {
        return;
    }
    let gl = &res.gl;
    unsafe {
        let fbo = NonZeroU32::new(saved.draw_fbo as u32).map(glow::NativeFramebuffer);
        gl.bind_framebuffer(glow::FRAMEBUFFER, fbo);
        gl.viewport(
            saved.viewport[0],
            saved.viewport[1],
            saved.viewport[2],
            saved.viewport[3],
        );
        gl.disable(glow::DEPTH_TEST);
        gl.disable(glow::CULL_FACE);
        gl.disable(glow::SCISSOR_TEST);
        gl.disable(glow::STENCIL_TEST);
        gl.enable(glow::BLEND);
        gl.color_mask(true, true, true, true);
        gl.blend_equation_separate(glow::FUNC_ADD, glow::FUNC_ADD);
        gl.blend_func_separate(
            glow::ONE,
            glow::ONE_MINUS_SRC_ALPHA,
            glow::ONE,
            glow::ONE_MINUS_SRC_ALPHA,
        );
        gl.bind_vertex_array(Some(res.vao));
        gl.use_program(Some(res.prog_overlay));
        let uo = &res.u_overlay;
        gl.uniform_2_f32(
            uo.u_res.as_ref(),
            saved.viewport[2].max(1) as f32,
            saved.viewport[3].max(1) as f32,
        );
        gl.uniform_1_f32(uo.u_time.as_ref(), scene.time_secs);
        gl.uniform_1_f32(uo.u_dark.as_ref(), scene.dark_blend);
        gl.uniform_1_f32(
            uo.u_warp_p.as_ref(),
            if fx.warp_active {
                fx.warp_progress
            } else {
                -1.0
            },
        );
        gl.uniform_2_f32(uo.u_warp_from.as_ref(), fx.warp_from[0], fx.warp_from[1]);
        gl.uniform_2_f32(uo.u_warp_to.as_ref(), fx.warp_to[0], fx.warp_to[1]);
        gl.uniform_3_f32(
            uo.u_warp_rgb.as_ref(),
            fx.warp_rgb[0],
            fx.warp_rgb[1],
            fx.warp_rgb[2],
        );
        gl.uniform_1_f32(
            uo.u_sup_p.as_ref(),
            if fx.supernova_active {
                fx.supernova_progress
            } else {
                -1.0
            },
        );
        gl.uniform_2_f32(
            uo.u_sup_from.as_ref(),
            fx.supernova_from[0],
            fx.supernova_from[1],
        );
        gl.uniform_2_f32(uo.u_sup_to.as_ref(), fx.supernova_to[0], fx.supernova_to[1]);
        gl.uniform_3_f32(
            uo.u_sup_rgb.as_ref(),
            fx.supernova_rgb[0],
            fx.supernova_rgb[1],
            fx.supernova_rgb[2],
        );
        gl.uniform_1_f32(
            uo.u_rec_p.as_ref(),
            if fx.record_burst_active {
                fx.record_burst_progress
            } else {
                -1.0
            },
        );
        gl.uniform_2_f32(
            uo.u_rec_origin.as_ref(),
            fx.record_burst_origin[0],
            fx.record_burst_origin[1],
        );
        gl.uniform_1_f32(
            uo.u_port_p.as_ref(),
            if fx.portal_active {
                fx.portal_progress
            } else {
                -1.0
            },
        );
        gl.uniform_2_f32(
            uo.u_port_origin.as_ref(),
            fx.portal_origin[0],
            fx.portal_origin[1],
        );
        gl.uniform_1_f32(uo.u_drag.as_ref(), fx.magnetic_drag);
        gl.uniform_2_f32(uo.u_cursor.as_ref(), fx.cursor_norm[0], fx.cursor_norm[1]);
        gl.draw_arrays(glow::TRIANGLES, 0, 3);
    }
}

impl GlResources {
    unsafe fn destroy(self) {
        let gl = self.gl;
        unsafe {
            self.core_target.destroy(&gl);
            self.waveform_target.destroy(&gl);
            self.starmap_target.destroy(&gl);
            for (_, old) in self.retired_targets {
                old.destroy(&gl);
            }
            gl.delete_program(self.prog_atmosphere);
            gl.delete_program(self.prog_core);
            gl.delete_program(self.prog_waveform);
            gl.delete_program(self.prog_starmap);
            gl.delete_program(self.prog_overlay);
            gl.delete_vertex_array(self.vao);
        }
    }
}

/// Attach the 3-layer OpenGL renderer to a Slint `Window`.
/// Returns `Ok(())` if installed, or `Err` on software renderer (caller uses `software_canvas`).
pub fn attach_gpu_renderer(
    window: &slint::Window,
    shared: Arc<Mutex<GpuSharedState>>,
) -> Result<(), slint::SetRenderingNotifierError> {
    let mut resources: Option<GlResources> = None;

    window.set_rendering_notifier(move |state, graphics_api| {
        match state {
            RenderingState::RenderingSetup => {
                if let Some(old) = resources.take() {
                    let on_teardown = {
                        let mut g = shared.lock();
                        g.core_tex = None;
                        g.waveform_tex = None;
                        g.starmap_tex = None;
                        g.starmap_failed_size = None;
                        g.bound_starmap_tex_id = 0;
                        g.gl_epoch = g.gl_epoch.wrapping_add(1);
                        g.active_gpu = false;
                        g.on_teardown.clone()
                    };
                    if let Some(cb) = on_teardown {
                        cb();
                    }
                    unsafe {
                        old.destroy();
                    }
                }
                if let GraphicsAPI::NativeOpenGL { get_proc_address } = graphics_api {
                    let gl = unsafe {
                        glow::Context::from_loader_function(|s| {
                            let cstr = std::ffi::CString::new(s).unwrap_or_default();
                            get_proc_address(CStr::from_bytes_with_nul(cstr.as_bytes_with_nul()).unwrap())
                        })
                    };
                    let (ver_str, renderer_str) = unsafe {
                        (
                            gl.get_parameter_string(glow::VERSION),
                            gl.get_parameter_string(glow::RENDERER),
                        )
                    };
                    let header = if ver_str.starts_with("OpenGL ES") {
                        "#version 300 es\nprecision highp float;\n"
                    } else {
                        "#version 330 core\n"
                    };
                    info!("AetherDL 3-Layer GPU Pipeline initialized on: {renderer_str} ({ver_str})");

                    let saved = unsafe { SavedGlState::capture(&gl) };
                    let mut vao: Option<glow::VertexArray> = None;
                    let mut prog_atmosphere: Option<glow::Program> = None;
                    let mut prog_core: Option<glow::Program> = None;
                    let mut prog_waveform: Option<glow::Program> = None;
                    let mut prog_starmap: Option<glow::Program> = None;
                    let mut prog_overlay: Option<glow::Program> = None;
                    let mut core_target: Option<OffscreenTarget> = None;
                    let mut waveform_target: Option<OffscreenTarget> = None;
                    let mut starmap_target: Option<OffscreenTarget> = None;

                    let setup_res: Result<(), String> = (|| unsafe {
                        vao = Some(gl.create_vertex_array()?);
                        prog_atmosphere =
                            Some(compile_program(&gl, header, FULLSCREEN_VS, ATMOSPHERE_FS)?);
                        prog_core = Some(compile_program(&gl, header, FULLSCREEN_VS, CORE_FS)?);
                        prog_waveform =
                            Some(compile_program(&gl, header, FULLSCREEN_VS, WAVEFORM_FS)?);
                        prog_starmap =
                            Some(compile_program(&gl, header, FULLSCREEN_VS, STARMAP_FS)?);
                        prog_overlay =
                            Some(compile_program(&gl, header, FULLSCREEN_VS, OVERLAY_FS)?);
                        let max_tex = gl.get_parameter_i32(glow::MAX_TEXTURE_SIZE).max(1024) as u32;
                        let (core_sz, (sm_w, sm_h)) = {
                            let mut g = shared.lock();
                            g.max_texture_size = max_tex;
                            g.starmap_failed_size = None;
                            (
                                g.core_fbo_size.clamp(256, 1024.min(max_tex)),
                                (
                                    g.starmap_desired_size.0.clamp(320, 3840.min(max_tex)),
                                    g.starmap_desired_size.1.clamp(120, 1024.min(max_tex)),
                                ),
                            )
                        };
                        core_target = Some(OffscreenTarget::create(&gl, core_sz, core_sz)?);
                        waveform_target =
                            Some(OffscreenTarget::create(&gl, 1280.min(max_tex), 220)?);
                        starmap_target = Some(OffscreenTarget::create(&gl, sm_w, sm_h)?);
                        Ok(())
                    })();

                    match setup_res {
                        Ok(()) => {
                            let pa = prog_atmosphere.expect("prog_atmosphere initialized");
                            let pc = prog_core.expect("prog_core initialized");
                            let pw = prog_waveform.expect("prog_waveform initialized");
                            let ps = prog_starmap.expect("prog_starmap initialized");
                            let po = prog_overlay.expect("prog_overlay initialized");
                            let (u_atmo, u_core, u_wave, u_star, u_overlay) = unsafe {
                                (
                                    AtmoUniforms::lookup(&gl, pa),
                                    CoreUniforms::lookup(&gl, pc),
                                    WaveformUniforms::lookup(&gl, pw),
                                    StarmapUniforms::lookup(&gl, ps),
                                    OverlayUniforms::lookup(&gl, po),
                                )
                            };
                            unsafe {
                                saved.restore(&gl);
                            }
                            let ct = core_target.expect("core_target initialized");
                            let wt = waveform_target.expect("waveform_target initialized");
                            let st = starmap_target.expect("starmap_target initialized");
                            let res = GlResources {
                                gl,
                                vao: vao.expect("vao initialized"),
                                prog_atmosphere: pa,
                                prog_core: pc,
                                prog_waveform: pw,
                                prog_starmap: ps,
                                prog_overlay: po,
                                u_atmo,
                                u_core,
                                u_wave,
                                u_star,
                                u_overlay,
                                core_target: ct,
                                waveform_target: wt,
                                starmap_target: st,
                                starmap_initialized: false,
                                retired_targets: Vec::new(),
                                starmap_pending_resize: None,
                            };
                            let core_desc = res.core_target.tex_descriptor();
                            let wave_desc = res.waveform_target.tex_descriptor();
                            let star_desc = res.starmap_target.tex_descriptor();
                            let on_setup = {
                                let mut g = shared.lock();
                                g.renderer_name = renderer_str;
                                g.core_tex = Some(core_desc);
                                g.waveform_tex = Some(wave_desc);
                                g.starmap_tex = Some(star_desc);
                                g.gl_epoch = g.gl_epoch.wrapping_add(1);
                                g.active_gpu = true;
                                g.on_setup.clone()
                            };
                            resources = Some(res);
                            if let Some(cb) = on_setup {
                                cb(core_desc, wave_desc, star_desc);
                            }
                        }
                        Err(err) => {
                            warn!("AetherDL GPU shader setup failed ({err}); keeping tiny-skia fallback");
                            unsafe {
                                if let Some(t) = starmap_target {
                                    t.destroy(&gl);
                                }
                                if let Some(t) = waveform_target {
                                    t.destroy(&gl);
                                }
                                if let Some(t) = core_target {
                                    t.destroy(&gl);
                                }
                                if let Some(p) = prog_overlay {
                                    gl.delete_program(p);
                                }
                                if let Some(p) = prog_starmap {
                                    gl.delete_program(p);
                                }
                                if let Some(p) = prog_waveform {
                                    gl.delete_program(p);
                                }
                                if let Some(p) = prog_core {
                                    gl.delete_program(p);
                                }
                                if let Some(p) = prog_atmosphere {
                                    gl.delete_program(p);
                                }
                                if let Some(v) = vao {
                                    gl.delete_vertex_array(v);
                                }
                                saved.restore(&gl);
                            }
                        }
                    }
                }
            }
            RenderingState::BeforeRendering => {
                if let Some(res) = resources.as_mut() {
                    let (scene, render_starmap, desired_sm, bound_starmap_tex_id, starmap_failed_size) = {
                        let g = shared.lock();
                        let max_tex = g.max_texture_size.max(1024);
                        (
                            g.scene.clone(),
                            should_render_starmap(
                                g.render_starmap,
                                g.frame_count,
                                res.starmap_initialized,
                            ),
                            (
                                g.starmap_desired_size.0.clamp(320, 3840.min(max_tex)),
                                g.starmap_desired_size.1.clamp(120, 1024.min(max_tex)),
                            ),
                            g.bound_starmap_tex_id,
                            g.starmap_failed_size,
                        )
                    };
                    // Always render Layer 2 FBO canvases so Core/Waveform/StarMap stay fresh even
                    // under Subtle/None glow or High Contrast; Layer 1 atmosphere respects glow_scale.
                    let saved = unsafe { SavedGlState::capture(&res.gl) };
                    unsafe {
                        // Decrement existing retired FBO counters BEFORE pushing any newly retired
                        // FBO, and ONLY destroy an old texture once its countdown reaches 0 AND
                        // Slint's UI thread has rebound away from it (`tex_id != bound_starmap_tex_id`).
                        let mut i = 0;
                        while i < res.retired_targets.len() {
                            res.retired_targets[i].0 = res.retired_targets[i].0.saturating_sub(1);
                            if res.retired_targets[i].0 == 0
                                && res.retired_targets[i].1.tex.0.get() != bound_starmap_tex_id
                            {
                                let (_, old) = res.retired_targets.swap_remove(i);
                                old.destroy(&res.gl);
                            } else {
                                i += 1;
                            }
                        }

                        // Dynamically match Star Map FBO to exact 1:1 physical display pixels
                        // with ~80ms resize debounce so continuous window dragging never churns VRAM.
                        if render_starmap {
                            if res.starmap_target.width != desired_sm.0
                                || res.starmap_target.height != desired_sm.1
                            {
                                let now = Instant::now();
                                let ready_to_resize = match res.starmap_pending_resize {
                                    Some((pending_sz, since)) if pending_sz == desired_sm => {
                                        now.saturating_duration_since(since) >= Duration::from_millis(80)
                                    }
                                    _ => {
                                        res.starmap_pending_resize = Some((desired_sm, now));
                                        !res.starmap_initialized
                                    }
                                };
                                if ready_to_resize && starmap_failed_size != Some(desired_sm) {
                                    res.starmap_pending_resize = None;
                                    match OffscreenTarget::create(
                                        &res.gl,
                                        desired_sm.0,
                                        desired_sm.1,
                                    ) {
                                        Ok(new_sm) => {
                                            let old_sm =
                                                std::mem::replace(&mut res.starmap_target, new_sm);
                                            res.retired_targets.push((3, old_sm));
                                            let mut g = shared.lock();
                                            g.starmap_tex =
                                                Some(res.starmap_target.tex_descriptor());
                                            g.starmap_failed_size = None;
                                        }
                                        Err(err) => {
                                            warn!(
                                                "StarMap FBO resize to {}x{} failed ({err}); keeping previous target",
                                                desired_sm.0, desired_sm.1
                                            );
                                            shared.lock().starmap_failed_size = Some(desired_sm);
                                        }
                                    }
                                }
                            } else {
                                res.starmap_pending_resize = None;
                                if starmap_failed_size.is_some() {
                                    shared.lock().starmap_failed_size = None;
                                }
                            }
                        }

                        render_all_fbo_canvases(res, &scene, render_starmap);
                        if render_starmap {
                            res.starmap_initialized = true;
                        }
                        if !scene.high_contrast && scene.effects_tier >= 1 {
                            render_atmosphere_underlay(res, &saved, &scene);
                        }
                        saved.restore(&res.gl);
                    }
                }
            }
            RenderingState::AfterRendering => {
                if let Some(res) = resources.as_ref() {
                    let (scene, capture_cb) = {
                        let mut g = shared.lock();
                        g.frame_count = g.frame_count.saturating_add(1);
                        (g.scene.clone(), g.capture_next_frame.take())
                    };
                    let saved = unsafe { SavedGlState::capture(&res.gl) };
                    if !scene.high_contrast && scene.effects_tier >= 1 {
                        unsafe {
                            render_particle_overlay(res, &saved, &scene);
                        }
                    }
                    if let Some(mut cb) = capture_cb
                        && saved.viewport[2] > 0
                        && saved.viewport[3] > 0
                    {
                        let w = saved.viewport[2] as u32;
                        let h = saved.viewport[3] as u32;
                        let mut rgba = vec![0u8; (w * h * 4) as usize];
                        unsafe {
                            let fbo = NonZeroU32::new(saved.draw_fbo as u32).map(glow::NativeFramebuffer);
                            res.gl.bind_framebuffer(glow::READ_FRAMEBUFFER, fbo);
                            res.gl.pixel_store_i32(glow::PACK_ALIGNMENT, 1);
                            res.gl.read_pixels(
                                saved.viewport[0],
                                saved.viewport[1],
                                w as i32,
                                h as i32,
                                glow::RGBA,
                                glow::UNSIGNED_BYTE,
                                glow::PixelPackData::Slice(Some(&mut rgba)),
                            );
                        }
                        // Flip vertically from OpenGL bottom-left to standard top-left RGBA
                        let row_bytes = (w * 4) as usize;
                        let mut flipped = vec![0u8; rgba.len()];
                        for y in 0..h as usize {
                            let src = (h as usize - 1 - y) * row_bytes;
                            let dst = y * row_bytes;
                            flipped[dst..dst + row_bytes].copy_from_slice(&rgba[src..src + row_bytes]);
                        }
                        cb(w, h, flipped);
                    }
                    unsafe {
                        saved.restore(&res.gl);
                    }
                }
            }
            RenderingState::RenderingTeardown => {
                if let Some(res) = resources.take() {
                    let on_teardown = {
                        let mut g = shared.lock();
                        g.core_tex = None;
                        g.waveform_tex = None;
                        g.starmap_tex = None;
                        g.starmap_failed_size = None;
                        g.bound_starmap_tex_id = 0;
                        g.gl_epoch = g.gl_epoch.wrapping_add(1);
                        g.active_gpu = false;
                        g.on_teardown.clone()
                    };
                    // Synchronously clear Slint's BorrowedOpenGLTextures BEFORE deleting GL handles.
                    if let Some(cb) = on_teardown {
                        cb();
                    }
                    unsafe {
                        res.destroy();
                    }
                }
            }
            _ => {}
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn gpu_shared_state_lifecycle_hooks_can_update_shared_state_without_deadlock() {
        let shared = Arc::new(Mutex::new(GpuSharedState::default()));
        let teardown_calls = Arc::new(AtomicUsize::new(0));
        let setup_calls = Arc::new(AtomicUsize::new(0));

        let td_cnt = Arc::clone(&teardown_calls);
        let td_shared = Arc::clone(&shared);
        let su_cnt = Arc::clone(&setup_calls);
        let su_shared = Arc::clone(&shared);
        shared.lock().set_lifecycle_hooks(
            move || {
                td_shared.lock().bound_starmap_tex_id = 0;
                td_cnt.fetch_add(1, Ordering::Relaxed);
            },
            move |_core, _wave, star| {
                su_shared.lock().bound_starmap_tex_id = star.0;
                su_cnt.fetch_add(1, Ordering::Relaxed);
            },
        );

        let on_setup = shared.lock().on_setup.clone().expect("setup hook set");
        on_setup((10, 512, 512), (11, 1280, 220), (12, 1463, 295));
        assert_eq!(setup_calls.load(Ordering::Relaxed), 1);
        assert_eq!(shared.lock().bound_starmap_tex_id, 12);

        let on_teardown = shared
            .lock()
            .on_teardown
            .clone()
            .expect("teardown hook set");
        on_teardown();
        assert_eq!(teardown_calls.load(Ordering::Relaxed), 1);
        assert_eq!(shared.lock().bound_starmap_tex_id, 0);
    }

    #[test]
    fn should_render_starmap_forces_initial_pass_after_teardown_even_with_high_frame_count() {
        // Initial boot
        assert!(should_render_starmap(false, 0, false));
        // Steady state on Downloads page after starmap has rendered once
        assert!(!should_render_starmap(false, 1200, true));
        // After Wayland hide_to_tray() -> show_and_focus_window() on Downloads page:
        // `frame_count` is still high and `render_starmap` is false, but fresh `GlResources`
        // starts with `starmap_initialized == false`, forcing an immediate first pass.
        assert!(should_render_starmap(false, 1200, false));
        // Universe tab active always renders starmap
        assert!(should_render_starmap(true, 1200, true));
    }

    #[test]
    fn gpu_shared_state_tracks_max_texture_size_and_starmap_failed_size_settlement() {
        let mut g = GpuSharedState::default();
        assert_eq!(g.max_texture_size, 4096);
        assert_eq!(g.starmap_failed_size, None);

        // Simulate a GPU with GL_MAX_TEXTURE_SIZE = 2048 rejecting a 2048x512 FBO resize
        g.max_texture_size = 2048;
        let clamped_w = 3840u32.clamp(320, 3840.min(g.max_texture_size));
        assert_eq!(clamped_w, 2048);
        g.starmap_failed_size = Some((clamped_w, 512));
        let star_tex_ready = g
            .starmap_tex
            .is_some_and(|(_, sw, sh)| (sw, sh) == (clamped_w, 512))
            || g.starmap_failed_size == Some((clamped_w, 512));
        assert!(
            star_tex_ready,
            "failed StarMap FBO size must count as settled so the motion timer can sleep at 0 Hz"
        );
    }

    #[test]
    fn glsl_shaders_declare_every_rust_uniform_and_clean_light_mode_blending() {
        for name in [
            "u_res",
            "u_time",
            "u_speed",
            "u_dark",
            "u_record",
            "u_frost",
            "u_focus",
            "u_error",
            "u_orb_center",
            "u_parallax",
            "u_mouse",
            "u_accent",
            "u_glow",
        ] {
            assert!(
                ATMOSPHERE_FS.contains(name),
                "ATMOSPHERE_FS missing uniform {name}"
            );
        }
        for name in [
            "u_time",
            "u_speed",
            "u_dark",
            "u_hc",
            "u_record",
            "u_frost",
            "u_capture",
            "u_capture_prog",
            "u_offline",
            "u_error",
            "u_error_agitation",
            "u_accent",
            "u_sat_count",
            "u_sat_pos",
            "u_sat_col",
        ] {
            assert!(CORE_FS.contains(name), "CORE_FS missing uniform {name}");
        }
        for name in [
            "u_time",
            "u_dark",
            "u_hc",
            "u_aspect",
            "u_record",
            "u_error",
            "u_accent",
            "u_peak_norm",
            "u_samples",
        ] {
            assert!(
                WAVEFORM_FS.contains(name),
                "WAVEFORM_FS missing uniform {name}"
            );
        }
        for name in [
            "u_res",
            "u_aspect",
            "u_corner_frac",
            "u_time",
            "u_dark",
            "u_hc",
            "u_accent",
            "u_speed",
            "u_record",
            "u_error",
            "u_frost",
            "u_capture",
            "u_parallax",
            "u_cursor",
            "u_star_count",
            "u_star_pos",
            "u_star_col",
        ] {
            assert!(
                STARMAP_FS.contains(name),
                "STARMAP_FS missing uniform {name}"
            );
        }
        assert!(
            !STARMAP_FS.contains("col - starfield"),
            "STARMAP_FS must never subtract starfield RGB in Porcelain Light mode"
        );
        assert!(
            OVERLAY_FS.contains("vec4(acc.rgb + darkRgb * a, acc.a)"),
            "OVERLAY_FS dark mode must use pure additive light without darkening UI beneath"
        );
    }
}
