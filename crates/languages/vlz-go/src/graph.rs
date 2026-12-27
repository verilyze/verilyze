// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! go.mod roots. No `go mod graph` and no invented transitive paths (W6-1).

use vlz_db::Package;
use vlz_manifest_parser::{DependencyScope, GraphRoot};

use crate::parser::GO_ECOSYSTEM;

fn go_pkg(name: &str, version: &str) -> Package {
    Package {
        name: name.to_string(),
        version: version.to_string(),
        ecosystem: Some(GO_ECOSYSTEM.to_string()),
        ..Default::default()
    }
}

/// Direct requires are production roots; `// indirect` stays unknown/transitive.
pub fn go_mod_roots(content: &str) -> Vec<GraphRoot> {
    let mut roots = Vec::new();
    let mut in_require = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("require (") {
            in_require = true;
            continue;
        }
        if in_require {
            if trimmed == ")" {
                in_require = false;
                continue;
            }
            push_require(&mut roots, trimmed);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("require ") {
            push_require(&mut roots, rest.trim());
        }
    }
    roots
}

fn push_require(roots: &mut Vec<GraphRoot>, line: &str) {
    let indirect = line.contains("// indirect");
    let code = line.split("//").next().unwrap_or(line).trim();
    let mut parts = code.split_whitespace();
    let Some(name) = parts.next() else {
        return;
    };
    let Some(version) = parts.next() else {
        return;
    };
    if indirect {
        return;
    }
    roots.push(GraphRoot {
        package: go_pkg(name, version),
        scope: DependencyScope::Production,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indirect_require_is_not_a_production_root() {
        let content = "module example.com/app\nrequire (\n  github.com/gin-gonic/gin v1.9.0\n  golang.org/x/sys v0.1.0 // indirect\n)\n";
        let roots = go_mod_roots(content);
        assert!(roots.iter().any(|r| {
            r.package.name == "github.com/gin-gonic/gin"
                && r.scope == DependencyScope::Production
        }));
        assert!(!roots.iter().any(|r| r.package.name == "golang.org/x/sys"));
    }

    #[test]
    fn single_line_require_and_incomplete_lines() {
        let roots = go_mod_roots(
            "module example.com/app\nrequire github.com/pkg/errors v0.9.1\nrequire (\n  \n  onlyname\n  golang.org/x/sys v0.1.0 // indirect\n)\n",
        );
        assert!(
            roots
                .iter()
                .any(|r| r.package.name == "github.com/pkg/errors")
        );
        assert_eq!(roots.len(), 1);
    }
}
