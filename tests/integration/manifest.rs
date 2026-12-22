use modwarden::manifest::{Limits, Manifest, ManifestError, ModuleRole};

#[test]
fn parses_minimal_manifest_with_defaults() {
    let toml = r#"
name = "hello"
version = "0.1.0"
"#;
    let m = Manifest::from_toml_str(toml).expect("minimal manifest should parse");
    assert_eq!(m.name, "hello");
    assert_eq!(m.version, "0.1.0");
    assert_eq!(m.role, ModuleRole::Handler);
    assert!(m.capabilities.net.is_none());
    assert!(m.capabilities.kv.is_none());
    assert!(!m.capabilities.log);
    assert_eq!(m.limits, Limits::default());
}

#[test]
fn guard_role_allows_log_only_and_rejects_net_or_kv() {
    let ok_guard = r#"
name = "input-guard"
version = "0.1.0"
role = "guard"
[capabilities]
log = true
"#;
    let m = Manifest::from_toml_str(ok_guard).expect("log-only guard should parse");
    assert_eq!(m.role, ModuleRole::Guard);
    assert!(m.capabilities.log);

    let net_guard = r#"
name = "bad-guard-net"
version = "0.1.0"
role = "guard"
[capabilities]
net = { allow = ["127.0.0.1"] }
"#;
    assert!(matches!(
        Manifest::from_toml_str(net_guard),
        Err(ManifestError::GuardForbiddenCapability(_))
    ));

    let kv_guard = r#"
name = "bad-guard-kv"
version = "0.1.0"
role = "guard"
[capabilities]
kv = { namespace = "hello" }
"#;
    assert!(matches!(
        Manifest::from_toml_str(kv_guard),
        Err(ManifestError::GuardForbiddenCapability(_))
    ));
}

#[test]
fn rejects_bad_name() {
    for bad in ["Bad_Name", "a", "1abc", "foo_bar", "has space"] {
        let toml = format!("name = \"{bad}\"\nversion = \"0.1.0\"\n");
        assert!(
            matches!(Manifest::from_toml_str(&toml), Err(ManifestError::InvalidName(_))),
            "expected InvalidName for {bad:?}"
        );
    }
}

#[test]
fn rejects_host_with_scheme_path_or_wildcard() {
    for bad in ["http://x", "x/y", "*.x", "a@b", "", "example.com:99999", "example.com:"] {
        let toml = format!(
            "name = \"fetcher\"\nversion = \"0.1.0\"\n[capabilities]\nnet = {{ allow = [\"{bad}\"] }}\n"
        );
        assert!(
            matches!(Manifest::from_toml_str(&toml), Err(ManifestError::InvalidHost(_))),
            "expected InvalidHost for {bad:?}"
        );
    }
}

#[test]
fn net_allows_host_any_port_when_no_port_declared() {
    let toml = r#"
name = "fetcher"
version = "0.1.0"
[capabilities]
net = { allow = ["127.0.0.1"] }
"#;
    let m = Manifest::from_toml_str(toml).unwrap();
    assert!(m.net_allows("127.0.0.1", Some(8080)));
    assert!(m.net_allows("127.0.0.1", None));
    assert!(!m.net_allows("127.0.0.2", Some(8080)));
}

#[test]
fn net_allows_exact_port_only_when_declared() {
    let toml = r#"
name = "fetcher"
version = "0.1.0"
[capabilities]
net = { allow = ["api.example.com:443"] }
"#;
    let m = Manifest::from_toml_str(toml).unwrap();
    assert!(m.net_allows("api.example.com", Some(443)));
    assert!(!m.net_allows("api.example.com", Some(80)));
    assert!(!m.net_allows("api.example.com", None));
}

#[test]
fn net_allows_is_case_insensitive_and_exact() {
    let toml = r#"
name = "fetcher"
version = "0.1.0"
[capabilities]
net = { allow = ["API.example.com"] }
"#;
    let m = Manifest::from_toml_str(toml).unwrap();
    assert!(m.net_allows("api.example.com", Some(443)));
    assert!(m.net_allows("API.EXAMPLE.COM", Some(80)));
    assert!(!m.net_allows("evil.api.example.com", Some(443)));
}
