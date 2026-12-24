// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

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
  <description>AetherDL - Universal Liquid Glass Download Manager</description>\n\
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

fn main() {
    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent".into());
    slint_build::compile_with_config("ui/app.slint", config)
        .expect("Failed to compile AetherDL Slint UI");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=../../assets/icons/aether.ico");

        #[cfg(target_os = "windows")]
        {
            let out_dir = std::path::PathBuf::from(
                std::env::var("OUT_DIR").expect("OUT_DIR must be set by Cargo"),
            );
            let manifest_path = out_dir.join("aether-dl.manifest");
            let manifest_xml = build_windows_app_manifest(env!("CARGO_PKG_VERSION"));
            std::fs::write(&manifest_path, manifest_xml)
                .expect("Failed to write Windows SxS application manifest");

            let mut res = winres::WindowsResource::new();
            res.set_icon("../../assets/icons/aether.ico");
            // Use set_manifest_file (NOT set_manifest!) because winres 0.1.12's set_manifest
            // prepends a leading ASCII space before `<?xml`, breaking XML 1.0 §2.8 and causing
            // ERROR_SXS_CANT_GEN_ACTCTX on Windows launch.
            res.set_manifest_file(
                manifest_path
                    .to_str()
                    .expect("OUT_DIR manifest path must be valid UTF-8"),
            );
            res.set("ProductName", "AetherDL");
            res.set("FileDescription", "AetherDL - Universal Liquid Glass Download Manager");
            res.set("CompanyName", "N3K0CH1");
            res.set(
                "LegalCopyright",
                "Copyright (C) 2026 N3K0CH1 - GNU GPL v3.0 (source: GPL-3.0-or-later; Slint: GPL-3.0-only)",
            );
            res.set("ProductVersion", env!("CARGO_PKG_VERSION"));
            res.set("FileVersion", env!("CARGO_PKG_VERSION"));
            if let Err(err) = res.compile() {
                println!("cargo:warning=winres resource compilation skipped: {err}");
            }
        }
    }
}
