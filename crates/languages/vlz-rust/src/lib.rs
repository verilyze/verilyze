// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

#![deny(unsafe_code)]

mod cargo_metadata;
mod finder;
mod graph;
mod parser;
mod reachability;
mod resolver;
#[cfg(feature = "tier-d")]
mod tier_d;

pub use cargo_metadata::{
    parse_cargo_metadata_packages, run_cargo_metadata, run_cargo_metadata_json,
};
pub use finder::{
    RUST_LOCK_FILE_NAME, RUST_MANIFEST_NAME, RustManifestFinder,
};
pub use parser::{CargoTomlParser, parse_cargo_toml};
pub use reachability::RustTierBAnalyzer;
pub use resolver::{CargoResolver, find_lock_file, parse_cargo_lock};
