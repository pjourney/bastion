//! Packaging checks: the fake MCP server stays off the default build.

#[test]
fn mcp_fake_bin_requires_non_default_feature() {
    let manifest = include_str!("../Cargo.toml");
    assert!(
        manifest.contains("name = \"mcp-fake\""),
        "mcp-fake bin declaration missing"
    );
    assert!(
        manifest.contains("required-features = [\"mcp-fake\"]"),
        "mcp-fake must be gated behind required-features"
    );
    assert!(
        manifest.contains("mcp-fake = []"),
        "mcp-fake feature must exist and stay empty/non-default"
    );
    assert!(
        !manifest.contains("default = [\"mcp-fake\"]")
            && !manifest.contains("default = [\"mcp-fake\",")
            && !manifest.contains(", \"mcp-fake\"]"),
        "mcp-fake must not be a default feature"
    );
}
