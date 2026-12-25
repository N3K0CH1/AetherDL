// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[cfg(target_os = "windows")]
fn windows_manifest_version(pkg_version: &str) -> String {
    let core = pkg_version.split(['-', '+']).next().unwrap_or("0.0.0");
    let mut parts: Vec<&str> = core.split('.').take(4).collect();
    while parts.len() < 4 {
        parts.push("0");
    }
    parts.join(".")
}

#[cfg(target_os = "windows")]
fn build_windows_app_manifest(pkg_version: &str) -> String {
    let ver = windows_manifest_version(pkg_version);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n\
  <assemblyIdentity version=\"{ver}\" processorArchitecture=\"*\" name=\"dev.n3k0ch1.AetherDL\" type=\"win32\"/>\n\
  <description>AetherDL - Universal Optical Kinetic Download Manager</description>\n\
  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\n\
    <security>\n\
      <requestedPrivileges>\n\
        <requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/>\n\
      </requestedPrivileges>\n\
    </security>\n\
  </trustInfo>\n\
  <application xmlns=\"urn:schemas-microsoft-com:asm.v3\">\n\
    <windowsSettings>\n\
      <dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">true/pm</dpiAware>\n\
      <dpiAwareness xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">PerMonitorV2</dpiAwareness>\n\
      <longPathAware xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">true</longPathAware>\n\
    </windowsSettings>\n\
  </application>\n\
</assembly>\n"
    )
}

/// Minimal zero-dependency parser for our structured `tokens.toml` (`[section]` + `key = value`).
fn parse_tokens_toml(src: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut section = String::new();
    for raw in src.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let mut val = v.trim();
            if let Some(stripped) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                val = stripped;
            }
            let full_key = if section.is_empty() {
                key.to_string()
            } else {
                format!("{section}.{key}")
            };
            map.insert(full_key, val.to_string());
        }
    }
    map
}

fn hex_to_rgb_f32(hex: &str) -> (f32, f32, f32) {
    let h = hex.trim().trim_start_matches('#');
    if h.len() != 6 {
        return (0.5, 0.5, 0.5);
    }
    let r = u8::from_str_radix(&h[0..2], 16).unwrap_or(128) as f32 / 255.0;
    let g = u8::from_str_radix(&h[2..4], 16).unwrap_or(128) as f32 / 255.0;
    let b = u8::from_str_radix(&h[4..6], 16).unwrap_or(128) as f32 / 255.0;
    (r, g, b)
}

fn generate_design_tokens(out_dir: &Path) {
    println!("cargo:rerun-if-changed=tokens.toml");
    println!("cargo:rerun-if-changed=../../assets/fonts/SpaceGrotesk.ttf");
    println!("cargo:rerun-if-changed=../../assets/fonts/Inter.ttf");
    println!("cargo:rerun-if-changed=../../assets/fonts/JetBrainsMono.ttf");

    let src = std::fs::read_to_string("tokens.toml")
        .expect("Failed to read crates/aether-app/tokens.toml");
    let tok = parse_tokens_toml(&src);
    let get = |k: &str| -> &str {
        tok.get(k)
            .map(String::as_str)
            .unwrap_or_else(|| panic!("Missing key `{k}` in tokens.toml"))
    };

    // 1. Generate `$OUT_DIR/tokens_generated.slint`
    let mut slint_out = String::new();
    slint_out.push_str("// AUTO-GENERATED from crates/aether-app/tokens.toml by build.rs\n");
    slint_out.push_str("export global Tokens {\n");
    slint_out.push_str(&format!(
        "    out property <string> font-display: \"{}\";\n",
        get("fonts.display")
    ));
    slint_out.push_str(&format!(
        "    out property <string> font-ui: \"{}\";\n",
        get("fonts.ui")
    ));
    slint_out.push_str(&format!(
        "    out property <string> font-mono: \"{}\";\n",
        get("fonts.mono")
    ));

    let color_keys = [
        ("prism-cyan-dark", "palette.prism.cyan_dark"),
        ("prism-indigo-dark", "palette.prism.indigo_dark"),
        ("prism-orchid-dark", "palette.prism.orchid_dark"),
        ("prism-cyan-light", "palette.prism.cyan_light"),
        ("prism-indigo-light", "palette.prism.indigo_light"),
        ("prism-orchid-light", "palette.prism.orchid_light"),
        ("gold-dark", "palette.gold.primary_dark"),
        ("gold-hi-dark", "palette.gold.highlight_dark"),
        ("gold-light", "palette.gold.primary_light"),
        ("gold-hi-light", "palette.gold.highlight_light"),
        ("emerald-dark", "palette.semantic.emerald_dark"),
        ("emerald-light", "palette.semantic.emerald_light"),
        ("amber-dark", "palette.semantic.amber_dark"),
        ("amber-light", "palette.semantic.amber_light"),
        ("rose-dark", "palette.semantic.rose_dark"),
        ("rose-light", "palette.semantic.rose_light"),
        ("purple-dark", "palette.semantic.purple_dark"),
        ("purple-light", "palette.semantic.purple_light"),
        ("cat-video-dark", "palette.categories.video_dark"),
        ("cat-video-light", "palette.categories.video_light"),
        ("cat-audio-dark", "palette.categories.audio_dark"),
        ("cat-audio-light", "palette.categories.audio_light"),
        ("cat-archive-dark", "palette.categories.archive_dark"),
        ("cat-archive-light", "palette.categories.archive_light"),
        ("cat-software-dark", "palette.categories.software_dark"),
        ("cat-software-light", "palette.categories.software_light"),
        ("cat-document-dark", "palette.categories.document_dark"),
        ("cat-document-light", "palette.categories.document_light"),
        ("cat-image-dark", "palette.categories.image_dark"),
        ("cat-image-light", "palette.categories.image_light"),
        ("cat-other-dark", "palette.categories.other_dark"),
        ("cat-other-light", "palette.categories.other_light"),
        ("obs-bg-base", "surfaces.obsidian.bg_base"),
        ("obs-bg-elevated", "surfaces.obsidian.bg_elevated"),
        ("obs-chrome-bg", "surfaces.obsidian.chrome_bg"),
        ("obs-glass-bg", "surfaces.obsidian.glass_bg"),
        ("obs-card-bg", "surfaces.obsidian.card_bg"),
        ("obs-card-hover", "surfaces.obsidian.card_hover"),
        ("obs-card-selected", "surfaces.obsidian.card_selected"),
        ("obs-inset-bg", "surfaces.obsidian.inset_bg"),
        ("obs-input-bg", "surfaces.obsidian.input_bg"),
        ("obs-pill-bg", "surfaces.obsidian.pill_bg"),
        ("obs-pill-hover", "surfaces.obsidian.pill_hover"),
        ("obs-dropdown-bg", "surfaces.obsidian.dropdown_bg"),
        ("obs-scrim-bg", "surfaces.obsidian.scrim_bg"),
        ("obs-track-bg", "surfaces.obsidian.track_bg"),
        ("obs-segment-bg", "surfaces.obsidian.segment_bg"),
        ("obs-border-chrome", "surfaces.obsidian.border_chrome"),
        ("obs-border-card", "surfaces.obsidian.border_card"),
        ("obs-border-strong", "surfaces.obsidian.border_strong"),
        ("obs-specular-top", "surfaces.obsidian.specular_top"),
        ("obs-divider", "surfaces.obsidian.divider"),
        ("obs-text-primary", "surfaces.obsidian.text_primary"),
        ("obs-text-secondary", "surfaces.obsidian.text_secondary"),
        ("obs-text-muted", "surfaces.obsidian.text_muted"),
        ("por-bg-base", "surfaces.porcelain.bg_base"),
        ("por-bg-elevated", "surfaces.porcelain.bg_elevated"),
        ("por-chrome-bg", "surfaces.porcelain.chrome_bg"),
        ("por-glass-bg", "surfaces.porcelain.glass_bg"),
        ("por-card-bg", "surfaces.porcelain.card_bg"),
        ("por-card-hover", "surfaces.porcelain.card_hover"),
        ("por-card-selected", "surfaces.porcelain.card_selected"),
        ("por-inset-bg", "surfaces.porcelain.inset_bg"),
        ("por-input-bg", "surfaces.porcelain.input_bg"),
        ("por-pill-bg", "surfaces.porcelain.pill_bg"),
        ("por-pill-hover", "surfaces.porcelain.pill_hover"),
        ("por-dropdown-bg", "surfaces.porcelain.dropdown_bg"),
        ("por-scrim-bg", "surfaces.porcelain.scrim_bg"),
        ("por-track-bg", "surfaces.porcelain.track_bg"),
        ("por-segment-bg", "surfaces.porcelain.segment_bg"),
        ("por-border-chrome", "surfaces.porcelain.border_chrome"),
        ("por-border-card", "surfaces.porcelain.border_card"),
        ("por-border-strong", "surfaces.porcelain.border_strong"),
        ("por-specular-top", "surfaces.porcelain.specular_top"),
        ("por-divider", "surfaces.porcelain.divider"),
        ("por-text-primary", "surfaces.porcelain.text_primary"),
        ("por-text-secondary", "surfaces.porcelain.text_secondary"),
        ("por-text-muted", "surfaces.porcelain.text_muted"),
    ];
    for (prop, key) in color_keys {
        slint_out.push_str(&format!("    out property <color> {prop}: {};\n", get(key)));
    }
    slint_out.push_str(&format!("    out property <length> radius-sm: {}px;\n", get("metrics.radius_sm")));
    slint_out.push_str(&format!("    out property <length> radius-md: {}px;\n", get("metrics.radius_md")));
    slint_out.push_str(&format!("    out property <length> radius-lg: {}px;\n", get("metrics.radius_lg")));
    slint_out.push_str(&format!("    out property <length> blur-overlay: {}px;\n", get("metrics.blur_overlay")));
    slint_out.push_str(&format!("    out property <length> blur-chrome: {}px;\n", get("metrics.blur_chrome")));
    slint_out.push_str(&format!("    out property <length> hero-height: {}px;\n", get("metrics.hero_height")));
    slint_out.push_str(&format!("    out property <length> hero-compact-height: {}px;\n", get("metrics.hero_compact_height")));
    slint_out.push_str("}\n");

    std::fs::write(out_dir.join("tokens_generated.slint"), slint_out)
        .expect("Failed to write tokens_generated.slint");

    // 2. Generate `$OUT_DIR/design_tokens.rs` for shaders, software fallback, and spring presets
    let mut rs_out = String::new();
    rs_out.push_str("// AUTO-GENERATED from crates/aether-app/tokens.toml by build.rs\n");
    let rgb_consts = [
        ("PRISM_CYAN_DARK", "palette.prism.cyan_dark"),
        ("PRISM_INDIGO_DARK", "palette.prism.indigo_dark"),
        ("PRISM_ORCHID_DARK", "palette.prism.orchid_dark"),
        ("PRISM_CYAN_LIGHT", "palette.prism.cyan_light"),
        ("PRISM_INDIGO_LIGHT", "palette.prism.indigo_light"),
        ("PRISM_ORCHID_LIGHT", "palette.prism.orchid_light"),
        ("GOLD_DARK", "palette.gold.primary_dark"),
        ("GOLD_HI_DARK", "palette.gold.highlight_dark"),
        ("GOLD_LIGHT", "palette.gold.primary_light"),
        ("OBS_BG_BASE", "surfaces.obsidian.bg_base"),
        ("POR_BG_BASE", "surfaces.porcelain.bg_base"),
        ("CAT_VIDEO_DARK", "palette.categories.video_dark"),
        ("CAT_AUDIO_DARK", "palette.categories.audio_dark"),
        ("CAT_ARCHIVE_DARK", "palette.categories.archive_dark"),
        ("CAT_SOFTWARE_DARK", "palette.categories.software_dark"),
        ("CAT_DOCUMENT_DARK", "palette.categories.document_dark"),
        ("CAT_IMAGE_DARK", "palette.categories.image_dark"),
        ("CAT_OTHER_DARK", "palette.categories.other_dark"),
        ("EMERALD_DARK", "palette.semantic.emerald_dark"),
        ("AMBER_DARK", "palette.semantic.amber_dark"),
        ("ROSE_DARK", "palette.semantic.rose_dark"),
    ];
    for (name, key) in rgb_consts {
        let (r, g, b) = hex_to_rgb_f32(get(key));
        rs_out.push_str(&format!(
            "#[allow(dead_code)] pub const {name}: [f32; 3] = [{r:.5}, {g:.5}, {b:.5}];\n"
        ));
    }
    for preset in ["snappy", "bouncy", "smooth", "heavy"] {
        let up = preset.to_ascii_uppercase();
        let k = get(&format!("springs.{preset}.stiffness"));
        let d = get(&format!("springs.{preset}.damping"));
        let m = get(&format!("springs.{preset}.mass"));
        rs_out.push_str(&format!(
            "#[allow(dead_code)] pub const SPRING_{up}: (f32, f32, f32) = ({k}, {d}, {m});\n"
        ));
    }
    let radius_lg: f32 = get("metrics.radius_lg").parse().unwrap_or(20.0);
    rs_out.push_str(&format!(
        "#[allow(dead_code)] pub const RADIUS_LG: f32 = {radius_lg:.1};\n"
    ));
    std::fs::write(out_dir.join("design_tokens.rs"), rs_out)
        .expect("Failed to write design_tokens.rs");
}

fn main() {
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
    generate_design_tokens(&out_dir);

    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent".into())
        .with_include_paths(vec![out_dir.clone()]);
    slint_build::compile_with_config("ui/app.slint", config)
        .expect("Failed to compile AetherDL Slint UI");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=../../assets/icons/aether.ico");

        #[cfg(target_os = "windows")]
        {
            let manifest_path = out_dir.join("aether-dl.manifest");
            let manifest_xml = build_windows_app_manifest(env!("CARGO_PKG_VERSION"));
            std::fs::write(&manifest_path, manifest_xml)
                .expect("Failed to write Windows SxS application manifest");

            let mut res = winres::WindowsResource::new();
            res.set_icon("../../assets/icons/aether.ico");
            res.set_manifest_file(
                manifest_path
                    .to_str()
                    .expect("OUT_DIR manifest path must be valid UTF-8"),
            );
            res.set("ProductName", "AetherDL");
            res.set("FileDescription", "AetherDL - Universal Optical Kinetic Download Manager");
            res.set("CompanyName", "N3K0CH1");
            res.set(
                "LegalCopyright",
                "Copyright (C) 2026 N3K0CH1 - GNU GPL v3.0 (source: GPL-3.0-or-later; Slint: GPL-3.0-only)",
            );
            res.set("ProductVersion", env!("CARGO_PKG_VERSION"));
            res.set("FileVersion", env!("CARGO_PKG_VERSION"));
            if let Err(err) = res.compile() {
                if std::env::var("PROFILE").as_deref() == Ok("release") {
                    panic!("winres resource compilation failed in release build: {err}");
                }
                println!("cargo:warning=winres resource compilation skipped: {err}");
            }
        }
    }
}
