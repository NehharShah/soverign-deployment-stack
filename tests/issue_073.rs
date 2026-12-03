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
    [
        "Chart.yaml",
        "values.yaml",
        "templates/deployment.yaml",
        "templates/rbac.yaml",
        "templates/service.yaml",
    ]
    .iter()
    .map(|path| ((*path).to_owned(), read(path)))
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
    // And the DANGEROUS verbs are nowhere.
    for verb in [
        "create",
        "delete",
        "deletecollection",
        "patch",
        "escalate",
        "impersonate",
    ] {
        assert!(
            !rbac.contains(&format!("\"{verb}\"")),
            "the Role must not carry {verb}"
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
