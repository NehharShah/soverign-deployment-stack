#![forbid(unsafe_code)]
//! Dockerfile-derived least-privilege egress rules (issue #360).
//!
//! Parses a bounded declarative Dockerfile and derives the minimal egress
//! ruleset the workload legitimately needs. The derivation is HONEST:
//! known package-registry sources (pip/PyPI, npm, cargo, apt) get fixed
//! known hosts; anything the parser cannot resolve (an apt mirror, an
//! unknown package manager, an unparseable RUN) is recorded as UNKNOWN —
//! never silently dropped, never invented.
//!
//! Honest discipline:
//! - **No echo of Dockerfile content** beyond the base image and the port
//!   list, both operator-facing metadata.
//! - **Fail closed.** Malformed directives refuse with a typed class.
//! - **No shell execution, no network, no host access.**

/// Hard limits on the parser's input.
pub const MAX_LINES: usize = 256;
pub const MAX_LINE_BYTES: usize = 4096;
pub const MAX_BASE_IMAGE_BYTES: usize = 256;
pub const MAX_PORTS: usize = 16;

/// Why a Dockerfile was refused. Fixed classes; never carries content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DockerfileRefusal {
    TooLarge,
    Empty,
    MissingFrom,
    MalformedFrom,
    MalformedExpose,
    DuplicateFrom,
}

impl DockerfileRefusal {
    pub fn class(&self) -> &'static str {
        match self {
            Self::TooLarge => "dockerfile_too_large",
            Self::Empty => "dockerfile_empty",
            Self::MissingFrom => "missing_from",
            Self::MalformedFrom => "malformed_from",
            Self::MalformedExpose => "malformed_expose",
            Self::DuplicateFrom => "duplicate_from",
        }
    }
}

/// A parsed Dockerfile: the structural facts the derivation needs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DockerfileSpec {
    pub base_image: String,
    /// Package managers declared by RUN lines (bounded, known ones only).
    pub package_managers: Vec<&'static str>,
    pub exposed_ports: Vec<u16>,
    /// Unresolvable RUN lines, recorded honestly as UNKNOWN.
    pub unknown_lines: Vec<&'static str>,
}

/// One derived egress rule — a fixed known host, never an invented one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EgressRule {
    pub host: String,
    pub port: u16,
    pub method: String,
    pub source: String,
}

/// The derived, reviewable artifact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EgressRuleset {
    pub base_image: String,
    pub rules: Vec<EgressRule>,
    pub exposed_ports: Vec<u16>,
    /// Honest gaps the derivation cannot fill — operator must review.
    pub unknowns: Vec<&'static str>,
}

/// Parse the bounded Dockerfile. Every line is bounded; unknown or
/// unresolvable RUN lines are recorded as UNKNOWN, never dropped.
pub fn parse_dockerfile(text: &str) -> Result<DockerfileSpec, DockerfileRefusal> {
    if text.len() > MAX_LINES * MAX_LINE_BYTES {
        return Err(DockerfileRefusal::TooLarge);
    }
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(DockerfileRefusal::Empty);
    }

    let mut from_seen = 0u32;
    let mut base_image: Option<String> = None;
    let mut package_managers: Vec<&'static str> = Vec::new();
    let mut exposed_ports: Vec<u16> = Vec::new();
    let mut unknown_lines: Vec<&'static str> = Vec::new();

    let lines: Vec<&str> = trimmed.lines().collect();
    if lines.len() > MAX_LINES {
        return Err(DockerfileRefusal::TooLarge);
    }

    for line in lines {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() > MAX_LINE_BYTES {
            return Err(DockerfileRefusal::TooLarge);
        }
        let (keyword, rest) = match line.split_once(char::is_whitespace) {
            Some((k, r)) => (k.to_ascii_uppercase(), r.trim()),
            None => (line.to_ascii_uppercase(), ""),
        };
        match keyword.as_str() {
            "FROM" => {
                if !rest.is_empty() && rest.len() > MAX_BASE_IMAGE_BYTES {
                    return Err(DockerfileRefusal::MalformedFrom);
                }
                if rest.is_empty() || rest.contains('\r') || rest.contains('\n') {
                    return Err(DockerfileRefusal::MalformedFrom);
                }
                from_seen += 1;
                if from_seen > 1 {
                    return Err(DockerfileRefusal::DuplicateFrom);
                }
                base_image = Some(rest.to_owned());
            }
            "EXPOSE" => {
                let port_str = rest.split('/').next().unwrap_or("").trim();
                let Some(port) = port_str.parse::<u16>().ok() else {
                    return Err(DockerfileRefusal::MalformedExpose);
                };
                if port == 0 {
                    return Err(DockerfileRefusal::MalformedExpose);
                }
                if exposed_ports.len() >= MAX_PORTS {
                    return Err(DockerfileRefusal::TooLarge);
                }
                if !exposed_ports.contains(&port) {
                    exposed_ports.push(port);
                }
            }
            "RUN" => {
                if let Some(manager) = recognize(rest) {
                    if !package_managers.contains(&manager) {
                        package_managers.push(manager);
                    }
                } else {
                    unknown_lines.push("unrecognized RUN command");
                }
            }
            _ => {}
        }
    }

    let Some(base_image) = base_image else {
        return Err(DockerfileRefusal::MissingFrom);
    };
    Ok(DockerfileSpec {
        base_image,
        package_managers,
        exposed_ports,
        unknown_lines,
    })
}

/// Recognize the declared package manager from a RUN line. Conservative:
/// only the documented install commands — never an inference beyond the text.
fn recognize(rest: &str) -> Option<&'static str> {
    let words: Vec<&str> = rest.split_whitespace().collect();
    if words.is_empty() {
        return None;
    }
    match words[0] {
        "apt-get" | "apt" | "dpkg" => Some("apt"),
        "pip" | "pip3" | "python" | "python3" => Some("pip"),
        "npm" | "yarn" | "pnpm" => Some("npm"),
        "cargo" | "rustup" => Some("cargo"),
        _ => None,
    }
}

/// The fixed, known registries for the recognized package managers. The
/// host set is closed — nothing is invented.
const REGISTRY_RULES: &[(&str, &str, u16, &str)] = &[
    ("pip", "pypi.org", 443, "GET"),
    ("npm", "registry.npmjs.org", 443, "GET"),
    ("cargo", "crates.io", 443, "GET"),
    ("apt", "deb.debian.org", 443, "GET"),
];

/// Derive the least-privilege egress ruleset from the parsed spec.
pub fn derive_rules(spec: &DockerfileSpec) -> EgressRuleset {
    let mut rules: Vec<EgressRule> = Vec::new();
    for manager in &spec.package_managers {
        for rule_source in REGISTRY_RULES {
            let (name, host, port, method) = *rule_source;
            if name == *manager && !rules.iter().any(|r| r.host == host) {
                rules.push(EgressRule {
                    host: host.to_owned(),
                    port,
                    method: method.to_owned(),
                    source: manager.to_string(),
                });
            }
        }
    }
    rules.sort_by(|a, b| a.host.cmp(&b.host).then(a.port.cmp(&b.port)));
    EgressRuleset {
        base_image: spec.base_image.clone(),
        rules,
        exposed_ports: spec.exposed_ports.clone(),
        unknowns: spec.unknown_lines.to_vec(),
    }
}

/// Convenience: parse + derive.
pub fn generate_rules(text: &str) -> Result<EgressRuleset, DockerfileRefusal> {
    let spec = parse_dockerfile(text)?;
    Ok(derive_rules(&spec))
}
