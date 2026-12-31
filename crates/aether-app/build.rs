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
        ("obs-chrome-bg", "surfaces.obsidian.chrome_bg"),
        ("obs-glass-bg", "surfaces.obsidian.glass_bg"),
        ("obs-card-bg", "surfaces.obsidian.card_bg"),
        ("obs-card-hover", "surfaces.obsidian.card_hover"),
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
        ("por-chrome-bg", "surfaces.porcelain.chrome_bg"),
        ("por-glass-bg", "surfaces.porcelain.glass_bg"),
        ("por-card-bg", "surfaces.porcelain.card_bg"),
        ("por-card-hover", "surfaces.porcelain.card_hover"),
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
    slint_out.push_str(&format!(
        "    out property <length> radius-sm: {}px;\n",
        get("metrics.radius_sm")
    ));
    slint_out.push_str(&format!(
        "    out property <length> radius-md: {}px;\n",
        get("metrics.radius_md")
    ));
    slint_out.push_str(&format!(
        "    out property <length> radius-lg: {}px;\n",
        get("metrics.radius_lg")
    ));
    slint_out.push_str(&format!(
        "    out property <length> blur-overlay: {}px;\n",
        get("metrics.blur_overlay")
    ));
    slint_out.push_str(&format!(
        "    out property <length> blur-chrome: {}px;\n",
        get("metrics.blur_chrome")
    ));
    slint_out.push_str(&format!(
        "    out property <length> hero-height: {}px;\n",
        get("metrics.hero_height")
    ));
    slint_out.push_str(&format!(
        "    out property <length> hero-compact-height: {}px;\n",
        get("metrics.hero_compact_height")
    ));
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
        ("CAT_VIDEO_LIGHT", "palette.categories.video_light"),
        ("CAT_AUDIO_DARK", "palette.categories.audio_dark"),
        ("CAT_AUDIO_LIGHT", "palette.categories.audio_light"),
        ("CAT_ARCHIVE_DARK", "palette.categories.archive_dark"),
        ("CAT_ARCHIVE_LIGHT", "palette.categories.archive_light"),
        ("CAT_SOFTWARE_DARK", "palette.categories.software_dark"),
        ("CAT_SOFTWARE_LIGHT", "palette.categories.software_light"),
        ("CAT_DOCUMENT_DARK", "palette.categories.document_dark"),
        ("CAT_DOCUMENT_LIGHT", "palette.categories.document_light"),
        ("CAT_IMAGE_DARK", "palette.categories.image_dark"),
        ("CAT_IMAGE_LIGHT", "palette.categories.image_light"),
        ("CAT_OTHER_DARK", "palette.categories.other_dark"),
        ("CAT_OTHER_LIGHT", "palette.categories.other_light"),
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

/// Minimal zero-dependency RFC 8259 parser for flat `{ "key": "value", ... }` locale JSON files.
fn parse_flat_json_strings(src: &str) -> BTreeMap<String, String> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    let skip_ws = |idx: &mut usize| {
        while *idx < len && bytes[*idx].is_ascii_whitespace() {
            *idx += 1;
        }
    };

    let parse_str = |idx: &mut usize| -> String {
        assert!(
            *idx < len && bytes[*idx] == b'"',
            "expected '\"' in en.json at byte {}",
            *idx
        );
        *idx += 1;
        let mut out = String::new();
        while *idx < len {
            let b = bytes[*idx];
            if b == b'"' {
                *idx += 1;
                return out;
            }
            if b == b'\\' {
                *idx += 1;
                assert!(*idx < len, "unterminated escape in en.json");
                match bytes[*idx] {
                    b'"' => {
                        out.push('"');
                        *idx += 1;
                    }
                    b'\\' => {
                        out.push('\\');
                        *idx += 1;
                    }
                    b'/' => {
                        out.push('/');
                        *idx += 1;
                    }
                    b'b' => {
                        out.push('\u{0008}');
                        *idx += 1;
                    }
                    b'f' => {
                        out.push('\u{000C}');
                        *idx += 1;
                    }
                    b'n' => {
                        out.push('\n');
                        *idx += 1;
                    }
                    b'r' => {
                        out.push('\r');
                        *idx += 1;
                    }
                    b't' => {
                        out.push('\t');
                        *idx += 1;
                    }
                    b'u' => {
                        *idx += 1;
                        assert!(
                            *idx + 4 <= len,
                            "truncated \\uXXXX escape in en.json at byte {}",
                            *idx
                        );
                        let hex = std::str::from_utf8(&bytes[*idx..*idx + 4])
                            .expect("invalid \\uXXXX in en.json");
                        let code = u16::from_str_radix(hex, 16)
                            .expect("invalid hex in \\uXXXX in en.json");
                        *idx += 4;
                        if (0xD800..=0xDBFF).contains(&code)
                            && *idx + 6 <= len
                            && bytes[*idx] == b'\\'
                            && bytes[*idx + 1] == b'u'
                        {
                            let low_hex = std::str::from_utf8(&bytes[*idx + 2..*idx + 6])
                                .expect("invalid surrogate pair in en.json");
                            let low = u16::from_str_radix(low_hex, 16)
                                .expect("invalid low surrogate hex in en.json");
                            assert!(
                                (0xDC00..=0xDFFF).contains(&low),
                                "invalid UTF-16 low surrogate \\u{low:04X} in en.json"
                            );
                            *idx += 6;
                            let cp =
                                0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            out.push(char::from_u32(cp).expect("invalid unicode scalar"));
                        } else {
                            out.push(char::from_u32(code as u32).expect("invalid unicode scalar"));
                        }
                    }
                    other => panic!("unsupported JSON escape \\{}", other as char),
                }
            } else {
                let rest = std::str::from_utf8(&bytes[*idx..]).expect("en.json must be UTF-8");
                let ch = rest.chars().next().expect("non-empty UTF-8 slice");
                out.push(ch);
                *idx += ch.len_utf8();
            }
        }
        panic!("unterminated JSON string in en.json");
    };

    let mut map = BTreeMap::new();
    skip_ws(&mut i);
    assert!(i < len && bytes[i] == b'{', "en.json must be a JSON object");
    i += 1;
    loop {
        skip_ws(&mut i);
        if i < len && bytes[i] == b'}' {
            break;
        }
        let k = parse_str(&mut i);
        skip_ws(&mut i);
        assert!(i < len && bytes[i] == b':', "expected ':' after key {k}");
        i += 1;
        skip_ws(&mut i);
        let v = parse_str(&mut i);
        map.insert(k, v);
        skip_ws(&mut i);
        if i < len && bytes[i] == b',' {
            i += 1;
        }
    }
    map
}

fn escape_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\u{000D}"),
            '\t' => out.push_str("\\u{0009}"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:04X}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn unescape_toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn strip_leading_badge_emoji(raw: &str) -> &str {
    raw.trim_start_matches(['⚡', '🔒', '⚠', '📁', ' '])
}

/// Generate `$OUT_DIR/i18n_generated.slint` and `$OUT_DIR/i18n_sync_generated.rs` from
/// `crates/aether-app/i18n_bindings.toml` + `crates/aether-i18n/locales/en.json`.
fn generate_i18n_bindings(out_dir: &Path) {
    println!("cargo:rerun-if-changed=i18n_bindings.toml");
    println!("cargo:rerun-if-changed=../aether-i18n/locales/en.json");

    let en_src = std::fs::read_to_string("../aether-i18n/locales/en.json")
        .expect("Failed to read crates/aether-i18n/locales/en.json");
    let en = parse_flat_json_strings(&en_src);

    let cfg_src = std::fs::read_to_string("i18n_bindings.toml")
        .expect("Failed to read crates/aether-app/i18n_bindings.toml");

    let mut slint_out = String::with_capacity(32 * 1024);
    slint_out.push_str("// AUTO-GENERATED from i18n_bindings.toml + locales/en.json by build.rs\n");
    slint_out.push_str("export global Tr {\n");

    let mut rs_out = String::with_capacity(48 * 1024);
    rs_out.push_str("// AUTO-GENERATED from i18n_bindings.toml + locales/en.json by build.rs\n");
    rs_out.push_str(
        "fn apply_generated_translations(g: &crate::Tr<'_>, tr: aether_i18n::Translator) {\n",
    );
    rs_out.push_str("    let s = |key: &str, fallback: &str| -> slint::SharedString {\n");
    rs_out.push_str("        slint::SharedString::from(tr.t_or(key, fallback))\n");
    rs_out.push_str("    };\n");
    rs_out.push_str("    let s_no_emoji = |key: &str, fallback: &str| -> slint::SharedString {\n");
    rs_out.push_str("        let raw = tr.t_or(key, fallback);\n");
    rs_out
        .push_str("        let cleaned = raw.trim_start_matches(['⚡', '🔒', '⚠', '📁', ' ']);\n");
    rs_out.push_str(
        "        slint::SharedString::from(if cleaned.is_empty() { fallback } else { cleaned })\n",
    );
    rs_out.push_str("    };\n");

    let mut section = String::new();
    for raw in cfg_src.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            panic!("Malformed line in i18n_bindings.toml: {line}");
        };
        let prop_kebab = k.trim();
        let val = v
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or_else(|| {
                panic!("Expected quoted value for `{prop_kebab}` in i18n_bindings.toml")
            });
        let prop_snake = prop_kebab.replace('-', "_");

        match section.as_str() {
            "bindings" => {
                let default_en = en.get(val).unwrap_or_else(|| {
                    panic!(
                        "i18n_bindings.toml references missing key `{val}` for `Tr.{prop_kebab}` (not in locales/en.json)"
                    )
                });
                let esc = escape_quoted(default_en);
                let val_esc = escape_quoted(val);
                slint_out.push_str(&format!(
                    "    in-out property <string> {prop_kebab}: \"{esc}\";\n"
                ));
                rs_out.push_str(&format!(
                    "    g.set_{prop_snake}(s(\"{val_esc}\", \"{esc}\"));\n"
                ));
            }
            "strip_emoji" => {
                let default_en = en.get(val).unwrap_or_else(|| {
                    panic!(
                        "i18n_bindings.toml [strip_emoji] references missing key `{val}` for `Tr.{prop_kebab}`"
                    )
                });
                let cleaned = strip_leading_badge_emoji(default_en);
                let esc = escape_quoted(cleaned);
                let val_esc = escape_quoted(val);
                slint_out.push_str(&format!(
                    "    in-out property <string> {prop_kebab}: \"{esc}\";\n"
                ));
                rs_out.push_str(&format!(
                    "    g.set_{prop_snake}(s_no_emoji(\"{val_esc}\", \"{esc}\"));\n"
                ));
            }
            "custom" => {
                let unescaped = unescape_toml_basic_string(val);
                let esc = escape_quoted(&unescaped);
                slint_out.push_str(&format!(
                    "    in-out property <string> {prop_kebab}: \"{esc}\";\n"
                ));
            }
            other => panic!("Unknown section `[{other}]` in i18n_bindings.toml"),
        }
    }

    slint_out.push_str("}\n");
    rs_out.push_str("}\n");

    std::fs::write(out_dir.join("i18n_generated.slint"), slint_out)
        .expect("Failed to write i18n_generated.slint");
    std::fs::write(out_dir.join("i18n_sync_generated.rs"), rs_out)
        .expect("Failed to write i18n_sync_generated.rs");
}

fn main() {
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
    generate_design_tokens(&out_dir);
    generate_i18n_bindings(&out_dir);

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
            res.set(
                "FileDescription",
                "AetherDL - Universal Optical Kinetic Download Manager",
            );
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
