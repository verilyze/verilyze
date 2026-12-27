// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Maven / Gradle scope. gradle.lockfile has no edges (W6-1).

use vlz_db::{MAVEN_ECOSYSTEM, Package};
use vlz_manifest_parser::{DependencyScope, GraphRoot};

fn maven_pkg(name: &str, version: &str) -> Package {
    Package {
        name: name.to_string(),
        version: version.to_string(),
        ecosystem: Some(MAVEN_ECOSYSTEM.to_string()),
        ..Default::default()
    }
}

fn scope_from_token(token: &str) -> DependencyScope {
    let lower = token.to_ascii_lowercase();
    if lower.contains("test") {
        DependencyScope::Development
    } else if lower.contains("provided") {
        DependencyScope::Optional
    } else {
        DependencyScope::Production
    }
}

fn gradle_scope_from_configs(configs: &str) -> DependencyScope {
    let mut saw_production = false;
    let mut saw_optional = false;
    let mut saw_development = false;
    for token in configs.split(',') {
        match scope_from_token(token.trim()) {
            DependencyScope::Production => saw_production = true,
            DependencyScope::Optional => saw_optional = true,
            DependencyScope::Development => saw_development = true,
            DependencyScope::Unknown => {}
        }
    }
    if saw_production {
        DependencyScope::Production
    } else if saw_optional {
        DependencyScope::Optional
    } else if saw_development {
        DependencyScope::Development
    } else {
        DependencyScope::Unknown
    }
}

/// POM dependency scopes: compile/runtime production, provided optional, test* development.
pub fn pom_xml_roots(content: &str) -> Vec<GraphRoot> {
    let mut roots = Vec::new();
    let mut group = String::new();
    let mut artifact = String::new();
    let mut version = String::new();
    let mut dep_type = String::new();
    let mut scope = "compile".to_string();
    let mut in_dep = false;
    let mut in_dependency_management = false;
    let mut in_plugin = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.contains("<dependencyManagement>") {
            in_dependency_management = true;
        }
        if trimmed.contains("</dependencyManagement>") {
            in_dependency_management = false;
        }
        if trimmed.contains("<plugin>") || trimmed.contains("<plugin ") {
            in_plugin = true;
        }
        if trimmed.contains("</plugin>") {
            in_plugin = false;
        }
        if in_dependency_management || in_plugin {
            in_dep = false;
            continue;
        }
        if trimmed.contains("<dependency>") {
            in_dep = true;
            group.clear();
            artifact.clear();
            version.clear();
            dep_type.clear();
            scope = "compile".to_string();
        }
        if !in_dep {
            continue;
        }
        if let Some(v) = xml_text(trimmed, "groupId") {
            group = v;
        }
        if let Some(v) = xml_text(trimmed, "artifactId") {
            artifact = v;
        }
        if let Some(v) = xml_text(trimmed, "version") {
            version = v;
        }
        if let Some(v) = xml_text(trimmed, "type") {
            dep_type = v;
        }
        if let Some(v) = xml_text(trimmed, "scope") {
            scope = v;
        }
        if trimmed.contains("</dependency>") {
            let skip = scope.eq_ignore_ascii_case("system")
                || scope.eq_ignore_ascii_case("import")
                || (dep_type.eq_ignore_ascii_case("pom")
                    && scope.eq_ignore_ascii_case("import"));
            if !skip && !group.is_empty() && !artifact.is_empty() {
                roots.push(GraphRoot {
                    package: maven_pkg(
                        &format!("{group}:{artifact}"),
                        if version.is_empty() { "any" } else { &version },
                    ),
                    scope: scope_from_token(&scope),
                });
            }
            in_dep = false;
        }
    }
    roots
}

fn xml_text(line: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = line.find(&open)? + open.len();
    let end = line.find(&close)?;
    Some(line[start..end].to_string())
}

/// gradle.lockfile configurations after `=` for scope. No edges.
pub fn gradle_lock_roots(content: &str) -> Vec<GraphRoot> {
    let mut roots = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("empty=") {
            continue;
        }
        let Some((coord, configs)) = trimmed.split_once('=') else {
            continue;
        };
        let mut parts = coord.split(':');
        let (Some(group), Some(artifact), Some(version)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        roots.push(GraphRoot {
            package: maven_pkg(&format!("{group}:{artifact}"), version),
            scope: gradle_scope_from_configs(configs),
        });
    }
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pom_provided_and_test_scopes() {
        let content = r#"
<project><dependencies>
<dependency><groupId>g</groupId><artifactId>runtime</artifactId><version>1</version><scope>runtime</scope></dependency>
<dependency><groupId>g</groupId><artifactId>provided</artifactId><version>1</version><scope>provided</scope></dependency>
<dependency><groupId>g</groupId><artifactId>junit</artifactId><version>1</version><scope>test</scope></dependency>
</dependencies></project>
"#;
        let roots = pom_xml_roots(content);
        assert!(roots.iter().any(|r| {
            r.package.name == "g:runtime"
                && r.scope == DependencyScope::Production
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "g:provided"
                && r.scope == DependencyScope::Optional
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "g:junit"
                && r.scope == DependencyScope::Development
        }));
    }

    #[test]
    fn gradle_lock_test_configuration_is_development() {
        let roots = gradle_lock_roots(
            "org.springframework:spring-core:5.0.5.RELEASE=testCompileClasspath\n",
        );
        assert_eq!(roots[0].scope, DependencyScope::Development);
    }

    #[test]
    fn gradle_lock_mixed_prod_and_test_configs_are_production() {
        let roots = gradle_lock_roots(
            "org.springframework:spring-core:5.0.5.RELEASE=compileClasspath,runtimeClasspath,testCompileClasspath\n",
        );
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].scope, DependencyScope::Production);
    }

    #[test]
    fn pom_roots_skip_dependency_management_and_keep_test_scope() {
        let content = r#"
<project>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>junit</groupId>
        <artifactId>junit</artifactId>
        <version>4.13.2</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13.2</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
"#;
        let roots = pom_xml_roots(content);
        assert_eq!(roots.len(), 1, "{roots:?}");
        assert_eq!(roots[0].package.name, "junit:junit");
        assert_eq!(roots[0].scope, DependencyScope::Development);
    }

    #[test]
    fn pom_roots_skip_plugin_and_import_dependencies() {
        let content = r#"
<project>
  <dependencies>
    <dependency>
      <groupId>com.direct</groupId>
      <artifactId>app</artifactId>
      <version>1.0</version>
    </dependency>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-boot-dependencies</artifactId>
      <version>3.0.0</version>
      <type>pom</type>
      <scope>import</scope>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <dependencies>
          <dependency>
            <groupId>g</groupId>
            <artifactId>plugin-dep</artifactId>
            <version>1</version>
          </dependency>
        </dependencies>
      </plugin>
    </plugins>
  </build>
</project>
"#;
        let roots = pom_xml_roots(content);
        assert!(roots.iter().any(|r| r.package.name == "com.direct:app"));
        assert!(!roots.iter().any(|r| {
            r.package.name == "org.springframework:spring-boot-dependencies"
        }));
        assert!(!roots.iter().any(|r| r.package.name == "g:plugin-dep"));
    }

    #[test]
    fn pom_default_scope_and_missing_version() {
        let content = r#"
<project><dependencies>
  <dependency>
    <groupId>g</groupId>
    <artifactId>noscopes</artifactId>
  </dependency>
  <dependency>
    <groupId>g</groupId>
    <artifactId>sys</artifactId>
    <version>1</version>
    <scope>system</scope>
  </dependency>
</dependencies></project>
"#;
        let roots = pom_xml_roots(content);
        assert!(roots.iter().any(|r| {
            r.package.name == "g:noscopes" && r.package.version == "any"
        }));
        assert!(!roots.iter().any(|r| r.package.name == "g:sys"));
    }

    #[test]
    fn gradle_lock_optional_unknown_and_skipped_lines() {
        let roots = gradle_lock_roots(
            "# comment\n\nempty=foo\nnot-a-coord\nbad:coord=compileClasspath\norg.example:provided:1.0=providedCompile\norg.example:mystery:1.0=\n",
        );
        assert!(roots.iter().any(|r| {
            r.package.name == "org.example:provided"
                && r.scope == DependencyScope::Optional
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "org.example:mystery"
                && r.scope == DependencyScope::Production
        }));
    }
}
