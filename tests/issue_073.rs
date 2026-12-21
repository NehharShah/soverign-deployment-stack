#![forbid(unsafe_code)]
//! Acceptance tests for issue #73 / work item 073: the Helm packaging
//! of the SovereignDeployment operator — a least-privilege chart with
//! NO default cluster-admin, NO host-secret mounts, NO public
//! management listener and a DIGEST-PINNED mutable-image refusal.

use std::fs;
fn chart_root() -> &'static str {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/enterprise/helm/sovereign-operator"
    )
}

fn read(path: &str) -> String {
    let full = format!("{}/{}", chart_root(), path);
    fs::read_to_string(full).expect("the chart file exists")
}

fn all_chart_files() -> Vec<(String, String)> {
    // Walk the ENTIRE chart directory at test time (the fresh-review
    // HIGH-1: the hardcoded five-file list let a sixth template escape
    // every absence sweep).
    use std::path::Path;
    fn walk(dir: &Path, prefix: &str, out: &mut Vec<(String, String)>) {
        for entry in fs::read_dir(dir).expect("chart directory readable") {
            let entry = entry.expect("chart entry readable");
            let path = entry.path();
            let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
            if path.is_dir() {
                walk(&path, &format!("{name}/"), out);
            } else {
                out.push((
                    name,
                    fs::read_to_string(&path).expect("chart file readable"),
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(Path::new(chart_root()), "", &mut out);
    assert!(out.len() >= 5, "the chart files exist");
    out
}

/// Every YAML token de-quoted: the dangerous-verb denial catches
/// quoted AND flow-style forms (the fresh-review HIGH-1).
fn dequoted(content: &str) -> String {
    content
        .chars()
        .filter(|c| *c != '"' && *c != '\'')
        .collect()
}

// ---------------------------------------------------------------------------
// NO cluster-admin, NO ClusterRole-by-default, NO public listener.
// ---------------------------------------------------------------------------

#[test]
fn the_chart_never_renders_cluster_admin_or_a_wide_role() {
    for (name, content) in all_chart_files() {
        assert!(
            !content.contains("cluster-admin"),
            "{name} mentions cluster-admin outside its disclosure comment"
        );
        // The roleRef is ALWAYS the namespaced Role: an escape hatch
        // producing a ClusterRoleBinding cannot exist.
        assert!(
            !content.contains("ClusterRoleBinding"),
            "{name} renders a ClusterRoleBinding"
        );
    }
    // The rbac rule verbs are bounded to the reconciler's needs.
    let rbac = read("templates/rbac.yaml");
    assert!(rbac.contains("kind: Role\n"));
    assert!(!rbac.contains("kind: ClusterRole"));
    for verb in ["get", "list", "watch"] {
        assert!(rbac.contains(&format!("\"{verb}\"")), "verb {verb} present");
    }
    // And the dangerous verbs are nowhere IN ANY SYNTACTIC FORM
    // (quoted or flow-style) across the WHOLE chart: the de-quoted
    // concatenated content may contain none of them. The allowed
    // verbs are get/list/watch/update only.
    let everything = dequoted(
        &all_chart_files()
            .iter()
            .map(|(_, content)| content.as_str())
            .collect::<String>(),
    );
    for verb in [
        "delete",
        "deletecollection",
        "patch",
        "escalate",
        "impersonate",
        "create",
    ] {
        assert!(
            !everything.contains(verb),
            "the chart carries the dangerous verb {verb}"
        );
    }
}

#[test]
fn the_image_is_digest_pinned_and_security_defaults_are_hard() {
    let values = read("values.yaml");
    let deployment = read("templates/deployment.yaml");
    // The image reference carries a sha256 DIGEST (bytes-level, broken
    // by Helm lines but both fragments present).
    assert!(values.contains("digest: sha256:"));
    assert!(deployment.contains("@{{ .Values.controller.image.digest }}"));
    assert!(!deployment.contains("{{ .Values.controller.image.tag }}"));
    // The hard securityContext defaults live in values and are
    // rendered into the deployment.
    for field in [
        "runAsNonRoot: true",
        "allowPrivilegeEscalation: false",
        "readOnlyRootFilesystem: true",
    ] {
        assert!(values.contains(field), "values missing {field:?}");
        assert!(deployment.contains("securityContext:"));
    }
    assert!(values.contains("drop:\n      - ALL"));
    // The dedicated (non-"default") service account.
    assert!(
        values.contains("name: sovereign-operator"),
        "the chart never uses the default service account"
    );
    assert!(
        deployment.contains("serviceAccountName: {{ .Values.controller.serviceAccount.name }}")
    );
    // Explicit automount decision and the seccomp profile (the
    // fresh-review LOW-6).
    assert!(deployment.contains("automountServiceAccountToken: true"));
    assert!(deployment.contains("type: RuntimeDefault"));
}

#[test]
fn no_host_secrets_or_hostpaths_and_no_public_listener() {
    for (name, content) in all_chart_files() {
        // NO hostPath volume may be rendered anywhere.
        assert!(!content.contains("hostPath"), "{name} renders a hostPath");
        // No NodePort or LoadBalancer service type (public listener).
        assert!(!content.contains("NodePort"), "{name} renders a NodePort");
        assert!(
            !content.contains("LoadBalancer"),
            "{name} renders a LoadBalancer"
        );
        // No Ingress template at all.
        assert!(
            !content.contains("kind: Ingress"),
            "{name} renders an Ingress"
        );
    }
    // The service is ClusterIP.
    assert!(read("templates/service.yaml").contains("type: ClusterIP"));
    // The secret-free binding: no secret volume or secretKeyRef exists.
    for (name, content) in all_chart_files() {
        assert!(
            !content.contains("secretKeyRef"),
            "{name} binds a host secret into the operator"
        );
    }
}

// ---------------------------------------------------------------------------
// The chart mirrors the #72 controller surface.
// ---------------------------------------------------------------------------

#[test]
fn the_scope_matches_the_reconciler_contract() {
    let values = read("values.yaml");
    // The ONE namespace scope (the #72 ControllerScope) and the
    // verbatim controller identity.
    assert!(values.contains("scopeNamespace: sovereign-workloads"));
    assert!(values.contains("controllerIdentity: sovereign-operator"));
    // The deployment passes them to the reconciler command.
    let deployment = read("templates/deployment.yaml");
    assert!(deployment.contains("--scope-namespace="));
    assert!(deployment.contains("--controller-identity="));
    // The namespace on every namespaced object is the scope.
    let rbac = read("templates/rbac.yaml");
    assert!(rbac.contains("namespace: {{ .Values.controller.scopeNamespace }}"));
    // The upgrade path: an image UPGRADE changes the digest (the
    // values' digest is the only mutable-installed identity).
    assert!(values.contains("An installer upgrading changes the DIGEST"));
}
