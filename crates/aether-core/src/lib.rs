// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Core data models, security hardening, cross-platform I/O, SQLite persistence,
//! host quota tracking, and proxy routing for AetherDL 3.0.

pub mod database;
pub mod fs_io;
pub mod models;
pub mod platform;
pub mod proxy;
pub mod quotas;
pub mod security;

pub const APP_NAME: &str = "AetherDL";
pub const APP_ID: &str = "dev.n3k0ch1.AetherDL";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEVELOPER: &str = "N3K0CH1";
pub const TAGLINE: &str = "Universal Download Manager";
pub const APP_LICENSE: &str = "GPL-3.0-or-later";
pub const COPYRIGHT: &str = "Copyright (C) 2026 N3K0CH1";
pub const REPO_URL: &str = "https://github.com/N3K0CH1/AetherDL";
pub const RELEASES_URL: &str = "https://github.com/N3K0CH1/AetherDL/releases";
pub const WIN32_APP_MUTEX: &str = "dev.n3k0ch1.AetherDL.Mutex";
