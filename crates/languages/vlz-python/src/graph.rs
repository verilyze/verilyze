// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Python manifest roots and lock edges (W6-1).

use std::path::Path;

use vlz_db::{PYPI_ECOSYSTEM, Package};
use vlz_manifest_parser::{
    DependencyEdge, DependencyScope, GraphRoot, ParserError,
};

use crate::parser::parse_pep508_dependency;

type PythonGraph = (Vec<GraphRoot>, Vec<DependencyEdge>, Vec<String>);

fn pypi_pkg(name: &str, version: &str) -> Package {
    Package {
        name: name.to_string(),
        version: version.to_string(),
        ecosystem: Some(PYPI_ECOSYSTEM.to_string()),
        ..Default::default()
    }
}

fn roots_from_toml_table(
    table: Option<&toml::value::Table>,
    scope: DependencyScope,
    skip_python: bool,
) -> Vec<GraphRoot> {
    let mut roots = Vec::new();
    let Some(table) = table else {
        return roots;
    };
    for (name, val) in table {
        if skip_python && name == "python" {
            continue;
        }
        let version = val
            .as_str()
            .map(ToOwned::to_owned)
            .or_else(|| {
                val.as_table()
                    .and_then(|t| t.get("version"))
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned)
            })
            .unwrap_or_else(|| "*".to_string());
        roots.push(GraphRoot {
            package: pypi_pkg(name, &version),
            scope,
        });
    }
    roots
}

/// Roots from Pipfile, pyproject, or requirements-style manifests.
pub fn python_manifest_roots(
    path: &Path,
    content: &str,
) -> Result<Vec<GraphRoot>, ParserError> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name == "Pipfile" {
        let value: toml::Value = toml::from_str(content).map_err(|e| {
            ParserError::Parse(format!("Pipfile parse error: {e}"))
        })?;
        let mut roots = roots_from_toml_table(
            value.get("packages").and_then(|v| v.as_table()),
            DependencyScope::Production,
            false,
        );
        roots.extend(roots_from_toml_table(
            value.get("dev-packages").and_then(|v| v.as_table()),
            DependencyScope::Development,
            false,
        ));
        return Ok(roots);
    }
    if name == "pyproject.toml" {
        let value: toml::Value = toml::from_str(content).map_err(|e| {
            ParserError::Parse(format!("pyproject.toml parse error: {e}"))
        })?;
        let mut roots = Vec::new();
        if let Some(project) = value.get("project") {
            if let Some(deps) =
                project.get("dependencies").and_then(|d| d.as_array())
            {
                for dep in deps {
                    if let Some(s) = dep.as_str()
                        && let Some(pkg) = parse_pep508_dependency(s)
                    {
                        roots.push(GraphRoot {
                            package: pkg,
                            scope: DependencyScope::Production,
                        });
                    }
                }
            }
            if let Some(opt) = project.get("optional-dependencies")
                && let Some(tbl) = opt.as_table()
            {
                for deps in tbl.values() {
                    if let Some(arr) = deps.as_array() {
                        for dep in arr {
                            if let Some(s) = dep.as_str()
                                && let Some(pkg) = parse_pep508_dependency(s)
                            {
                                roots.push(GraphRoot {
                                    package: pkg,
                                    scope: DependencyScope::Optional,
                                });
                            }
                        }
                    }
                }
            }
        }
        if let Some(poetry) = value.get("tool").and_then(|t| t.get("poetry")) {
            roots.extend(roots_from_toml_table(
                poetry.get("dependencies").and_then(|d| d.as_table()),
                DependencyScope::Production,
                true,
            ));
            if let Some(groups) =
                poetry.get("group").and_then(|g| g.as_table())
            {
                for group in groups.values() {
                    roots.extend(roots_from_toml_table(
                        group.get("dependencies").and_then(|d| d.as_table()),
                        DependencyScope::Development,
                        true,
                    ));
                }
            }
            if let Some(dev) =
                poetry.get("dev-dependencies").and_then(|d| d.as_table())
            {
                roots.extend(roots_from_toml_table(
                    Some(dev),
                    DependencyScope::Development,
                    true,
                ));
            }
        }
        return Ok(roots);
    }
    if name == "setup.cfg" {
        return Ok(setup_cfg_roots(content));
    }
    if name == "setup.py" {
        return Ok(setup_py_roots(content));
    }
    if crate::finder::is_requirements_manifest_name(name) {
        return Ok(requirements_roots(name, content));
    }
    Ok(Vec::new())
}

fn requirements_scope(name: &str) -> DependencyScope {
    let lower = name.to_ascii_lowercase();
    if lower.contains("dev") {
        DependencyScope::Development
    } else {
        DependencyScope::Production
    }
}

fn requirements_roots(name: &str, content: &str) -> Vec<GraphRoot> {
    let scope = requirements_scope(name);
    crate::parser::parse_requirements_txt(content)
        .unwrap_or_default()
        .into_iter()
        .map(|package| GraphRoot { package, scope })
        .collect()
}

fn setup_cfg_roots(content: &str) -> Vec<GraphRoot> {
    let mut roots = Vec::new();
    let mut in_options = false;
    let mut in_extras = false;
    let mut in_install_requires = false;
    for line in content.lines() {
        let trimmed = line.trim();
        let is_continuation = !line.is_empty()
            && (line.starts_with(' ') || line.starts_with('\t'))
            && !trimmed.is_empty();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
        {
            in_install_requires = false;
            continue;
        }
        if trimmed.starts_with('[') {
            in_options = trimmed == "[options]";
            in_extras = trimmed == "[options.extras_require]";
            in_install_requires = false;
            continue;
        }
        if in_options {
            if !is_continuation {
                if let Some((key, val)) = trimmed.split_once('=') {
                    if key.trim() == "install_requires" {
                        in_install_requires = true;
                        push_pep508_roots(
                            &mut roots,
                            val,
                            DependencyScope::Production,
                        );
                        if !val.trim().is_empty() && !val.trim().ends_with(',')
                        {
                            in_install_requires = false;
                        }
                    } else {
                        in_install_requires = false;
                    }
                } else {
                    in_install_requires = false;
                }
            } else if in_install_requires {
                push_pep508_roots(
                    &mut roots,
                    trimmed,
                    DependencyScope::Production,
                );
            }
        }
        if in_extras {
            if is_continuation {
                push_pep508_roots(
                    &mut roots,
                    trimmed,
                    DependencyScope::Optional,
                );
            } else if let Some((_, val)) = trimmed.split_once('=') {
                push_pep508_roots(&mut roots, val, DependencyScope::Optional);
            }
        }
    }
    roots
}

fn setup_py_roots(content: &str) -> Vec<GraphRoot> {
    crate::parser::parse_setup_py(content)
        .unwrap_or_default()
        .into_iter()
        .map(|package| GraphRoot {
            package,
            scope: DependencyScope::Production,
        })
        .collect()
}

fn push_pep508_roots(
    roots: &mut Vec<GraphRoot>,
    specs: &str,
    scope: DependencyScope,
) {
    for spec in specs.split([',', ';']) {
        if let Some(package) = parse_pep508_dependency(spec) {
            roots.push(GraphRoot { package, scope });
        }
    }
}

fn normalize_pypi_name(name: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in name.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_sep {
                out.push('-');
                prev_sep = true;
            }
        } else {
            out.extend(ch.to_lowercase());
            prev_sep = false;
        }
    }
    out
}

fn unique_pkg<'a>(packages: &'a [Package], name: &str) -> Option<&'a Package> {
    let want = normalize_pypi_name(name);
    let matches: Vec<&Package> = packages
        .iter()
        .filter(|p| normalize_pypi_name(&p.name) == want)
        .collect();
    if matches.len() == 1 {
        Some(matches[0])
    } else {
        None
    }
}

/// Edges from poetry / uv / pdm lock dependency tables.
pub fn python_lock_graph(path: &Path, content: &str) -> PythonGraph {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name == "Pipfile.lock" || content.trim_start().starts_with('{') {
        return pipfile_lock_graph(content);
    }
    match toml::from_str::<toml::Value>(content) {
        Ok(value) => toml_lock_graph(&value),
        Err(_) => (
            Vec::new(),
            Vec::new(),
            vec![
                "Python lock edges could not be parsed; omitting dependency paths"
                    .to_string(),
            ],
        ),
    }
}

fn pipfile_lock_graph(content: &str) -> PythonGraph {
    if serde_json::from_str::<serde_json::Value>(content).is_err() {
        return (
            Vec::new(),
            Vec::new(),
            vec![
                "Pipfile.lock edges could not be parsed; omitting dependency paths"
                    .to_string(),
            ],
        );
    }
    // Pipfile.lock lists the resolved set and has no edges. Directs come
    // from Pipfile; lock sections only supply scope hints.
    (Vec::new(), Vec::new(), Vec::new())
}

/// Scope from Pipfile.lock `default` vs `develop`. Not path roots.
pub fn pipfile_lock_scope_hints(content: &str) -> Vec<GraphRoot> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(content) else {
        return Vec::new();
    };
    let mut hints = Vec::new();
    for (section, scope) in [
        ("default", DependencyScope::Production),
        ("develop", DependencyScope::Development),
    ] {
        if let Some(map) = value.get(section).and_then(|v| v.as_object()) {
            for (name, entry) in map {
                let version = entry
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim_start_matches("==")
                    .to_string();
                hints.push(GraphRoot {
                    package: pypi_pkg(name, &version),
                    scope,
                });
            }
        }
    }
    hints
}

fn toml_lock_graph(value: &toml::Value) -> PythonGraph {
    let mut packages = Vec::new();
    let mut raw: Vec<(Package, Vec<String>)> = Vec::new();
    let mut warnings = Vec::new();
    let arrays = ["package", "packages"];
    let mut saw_deps = false;
    for key in arrays {
        let Some(arr) = value.get(key).and_then(|v| v.as_array()) else {
            continue;
        };
        for entry in arr {
            let Some(tbl) = entry.as_table() else {
                continue;
            };
            let Some(name) = tbl.get("name").and_then(|n| n.as_str()) else {
                continue;
            };
            let version =
                tbl.get("version").and_then(|v| v.as_str()).unwrap_or("");
            let pkg = pypi_pkg(name, version);
            packages.push(pkg.clone());
            let mut deps = Vec::new();
            if let Some(dep_tbl) =
                tbl.get("dependencies").and_then(|d| d.as_table())
            {
                saw_deps = true;
                deps.extend(dep_tbl.keys().cloned());
            } else if let Some(dep_arr) =
                tbl.get("dependencies").and_then(|d| d.as_array())
            {
                saw_deps = true;
                for item in dep_arr {
                    if let Some(s) = item.as_str() {
                        deps.push(
                            s.split([' ', '=', '<', '>', '!'])
                                .next()
                                .unwrap_or(s)
                                .to_string(),
                        );
                    } else if let Some(n) =
                        item.get("name").and_then(|v| v.as_str())
                    {
                        deps.push(n.to_string());
                    }
                }
            }
            raw.push((pkg, deps));
        }
    }
    let mut edges = Vec::new();
    for (parent, deps) in raw {
        for dep in deps {
            match unique_pkg(&packages, &dep) {
                Some(child) => edges.push(DependencyEdge {
                    from: parent.clone(),
                    to: child.clone(),
                }),
                None => warnings.push(format!(
                    "Python lock edge {dep} from {} could not be resolved",
                    parent.name
                )),
            }
        }
    }
    if !saw_deps {
        // pylock or locks without recorded edges: omit paths.
        return (Vec::new(), Vec::new(), warnings);
    }
    (Vec::new(), edges, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn pipfile_roots_split_dev() {
        let roots = python_manifest_roots(
            Path::new("Pipfile"),
            "[packages]\nrequests = \"*\"\n[dev-packages]\npytest = \"*\"\n",
        )
        .unwrap();
        assert!(roots.iter().any(|r| {
            r.package.name == "requests"
                && r.scope == DependencyScope::Production
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "pytest"
                && r.scope == DependencyScope::Development
        }));
    }

    #[test]
    fn poetry_lock_edges_from_dependency_table() {
        let content = r#"
[[package]]
name = "requests"
version = "2.31.0"
[package.dependencies]
urllib3 = ">=1"

[[package]]
name = "urllib3"
version = "2.0.0"
"#;
        let (_roots, edges, warnings) =
            python_lock_graph(Path::new("poetry.lock"), content);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].from.name, "requests");
        assert_eq!(edges[0].to.name, "urllib3");
    }

    #[test]
    fn pipfile_lock_does_not_treat_transitives_as_roots() {
        let content = r#"{
          "default": {
            "requests": {"version": "==2.31.0"},
            "urllib3": {"version": "==2.0.0"}
          },
          "develop": {
            "pytest": {"version": "==8.0.0"}
          }
        }"#;
        let (roots, edges, warnings) =
            python_lock_graph(Path::new("Pipfile.lock"), content);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(edges.is_empty());
        assert!(
            roots.is_empty(),
            "Pipfile.lock lists the resolved set, not directs: {roots:?}"
        );
        let hints = pipfile_lock_scope_hints(content);
        assert!(hints.iter().any(|h| {
            h.package.name == "requests"
                && h.scope == DependencyScope::Production
        }));
        assert!(hints.iter().any(|h| {
            h.package.name == "pytest"
                && h.scope == DependencyScope::Development
        }));
    }

    #[test]
    fn poetry_lock_edges_match_pep_503_dependency_keys() {
        let content = r#"
[[package]]
name = "google-auth"
version = "2.0.0"
[package.dependencies]
requests = ">=2"

[[package]]
name = "requests"
version = "2.31.0"
"#;
        let (_roots, edges, warnings) =
            python_lock_graph(Path::new("poetry.lock"), content);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(edges.iter().any(|e| {
            e.from.name == "google-auth" && e.to.name == "requests"
        }));

        let underscore = r#"
[[package]]
name = "app"
version = "1.0.0"
[package.dependencies]
google_auth = ">=2"

[[package]]
name = "google-auth"
version = "2.0.0"
"#;
        let (_roots, edges, warnings) =
            python_lock_graph(Path::new("poetry.lock"), underscore);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(
            edges.iter().any(|e| {
                e.from.name == "app" && e.to.name == "google-auth"
            })
        );
    }

    #[test]
    fn pyproject_pep621_optional_and_poetry_groups() {
        let pep = r#"
[project]
dependencies = ["flask>=3"]
[project.optional-dependencies]
docs = ["sphinx>=7"]
"#;
        let roots =
            python_manifest_roots(Path::new("pyproject.toml"), pep).unwrap();
        assert!(roots.iter().any(|r| {
            r.package.name == "flask" && r.scope == DependencyScope::Production
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "sphinx" && r.scope == DependencyScope::Optional
        }));

        let poetry = r#"
[tool.poetry.dependencies]
python = "^3.11"
requests = { version = "2.31.0" }
bare = 1
[tool.poetry.group.dev.dependencies]
pytest = "8"
[tool.poetry.dev-dependencies]
black = "24"
"#;
        let roots = python_manifest_roots(Path::new("pyproject.toml"), poetry)
            .unwrap();
        assert!(roots.iter().any(|r| {
            r.package.name == "requests" && r.package.version == "2.31.0"
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "bare" && r.package.version == "*"
        }));
        assert!(!roots.iter().any(|r| r.package.name == "python"));
        assert!(roots.iter().any(|r| {
            r.package.name == "pytest"
                && r.scope == DependencyScope::Development
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "black"
                && r.scope == DependencyScope::Development
        }));
        assert!(
            python_manifest_roots(Path::new("pyproject.toml"), "[").is_err()
        );
        assert!(python_manifest_roots(Path::new("Pipfile"), "[").is_err());
    }

    #[test]
    fn setup_cfg_setup_py_and_requirements_roots() {
        let cfg = "[metadata]\nname = app\n[options]\ninstall_requires =\n    requests>=2\nzip_safe = false\n[options.extras_require]\ndev =\n    pytest>=8\n";
        let roots =
            python_manifest_roots(Path::new("setup.cfg"), cfg).unwrap();
        assert!(roots.iter().any(|r| r.package.name == "requests"));
        assert!(roots.iter().any(|r| {
            r.package.name == "pytest" && r.scope == DependencyScope::Optional
        }));

        let setup = "from setuptools import setup\nsetup(install_requires=['flask>=3'])\n";
        let roots =
            python_manifest_roots(Path::new("setup.py"), setup).unwrap();
        assert!(roots.iter().any(|r| r.package.name == "flask"));

        let req = python_manifest_roots(
            Path::new("requirements.txt"),
            "flask==3.0.0\n",
        )
        .unwrap();
        assert_eq!(req[0].scope, DependencyScope::Production);
        let dev = python_manifest_roots(
            Path::new("requirements-dev.txt"),
            "pytest==8.0.0\n",
        )
        .unwrap();
        assert_eq!(dev[0].scope, DependencyScope::Development);
        let unknown =
            python_manifest_roots(Path::new("README.md"), "flask\n").unwrap();
        assert!(unknown.is_empty());
    }

    #[test]
    fn python_lock_array_deps_warnings_and_parse_failures() {
        let uv = r#"
[[package]]
name = "app"
version = "1.0.0"
dependencies = ["urllib3>=2", { name = "idna" }, 1]

[[package]]
name = "urllib3"
version = "2.0.0"

[[package]]
name = "idna"
version = "3.0"

[[package]]
name = "orphan"
version = "1.0.0"
dependencies = ["missing"]

[[packages]]
version = "0"

[[package]]
name = "skip-me"
"#;
        let (_roots, edges, warnings) =
            python_lock_graph(Path::new("uv.lock"), uv);
        assert!(edges.iter().any(|e| e.to.name == "urllib3"));
        assert!(edges.iter().any(|e| e.to.name == "idna"));
        assert!(warnings.iter().any(|w| w.contains("missing")));

        let no_deps = r#"
[[package]]
name = "app"
version = "1.0.0"
"#;
        let (_r, edges, _w) =
            python_lock_graph(Path::new("pylock.toml"), no_deps);
        assert!(edges.is_empty());

        let (_r, _e, warnings) =
            python_lock_graph(Path::new("poetry.lock"), "[[[");
        assert!(warnings.iter().any(|w| w.contains("could not be parsed")));

        let (_r, _e, warnings) =
            python_lock_graph(Path::new("Pipfile.lock"), "{");
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("Pipfile.lock edges could not be parsed"))
        );
        assert!(pipfile_lock_scope_hints("{").is_empty());
        let hints = pipfile_lock_scope_hints(
            r#"{"default":{"requests":{}},"develop":{"pytest":{"version":"==8.0.0"}}}"#,
        );
        assert!(hints.iter().any(|h| h.package.name == "requests"));
    }
}
