// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

#![deny(unsafe_code)]

mod finder;
mod graph;
mod parser;
mod reachability;
mod resolver;
#[cfg(feature = "tier-d")]
mod tier_d;

pub use finder::{GO_MANIFEST_NAME, GO_SUM_NAME, GoManifestFinder};
pub use parser::{GO_ECOSYSTEM, GoModParser, parse_go_mod, parse_go_sum};
pub use reachability::GoTierBAnalyzer;
pub use resolver::{
    GoResolver, find_go_mod_dir, go_package_manager_available,
    parse_go_list_m_all,
};
