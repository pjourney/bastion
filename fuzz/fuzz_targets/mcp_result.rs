#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let max_bytes = bastion::mcp::client::DEFAULT_MCP_RESULT_BYTES;
    if data.len() > max_bytes.saturating_add(1) {
        return;
    }
    let _ = bastion::mcp::client::parse_tool_result_json(data, max_bytes);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = bastion::mcp::client::parse_arguments(text);
        let _ = bastion::mcp::client::neutralize_fence_markers(text);
        let _ = bastion::mcp::client::fence_untrusted("fuzz", "echo", text);
    }
});
