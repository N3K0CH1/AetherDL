// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

fn main() {
    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent".into());
    slint_build::compile_with_config("ui/app.slint", config)
        .expect("Failed to compile AetherDL Slint UI");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=../../assets/icons/aether.ico");

        #[cfg(target_os = "windows")]
        {
            let mut res = winres::WindowsResource::new();
            res.set_icon("../../assets/icons/aether.ico");
            res.set("ProductName", "AetherDL");
            res.set("FileDescription", "AetherDL — Universal Liquid Glass Download Manager");
            res.set("CompanyName", "N3K0CH1");
            res.set("LegalCopyright", "Copyright (C) 2026 N3K0CH1 — GNU GPL v3.0 (source: GPL-3.0-or-later; Slint: GPL-3.0-only)");
            res.set("ProductVersion", env!("CARGO_PKG_VERSION"));
            res.set("FileVersion", env!("CARGO_PKG_VERSION"));
            if let Err(err) = res.compile() {
                println!("cargo:warning=winres resource compilation skipped: {err}");
            }
        }
    }
}
