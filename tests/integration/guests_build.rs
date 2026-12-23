use crate::common;

#[test]
fn guests_compile() {
    for name in [
        "hello",
        "hello-input-guard",
        "fetcher",
        "exfil",
        "spin",
        "membomb",
        "undeclared",
    ] {
        let bytes = common::guest_wasm(name);
        assert!(
            bytes.starts_with(b"\0asm"),
            "guest {name} did not produce a valid wasm binary"
        );
    }
}
