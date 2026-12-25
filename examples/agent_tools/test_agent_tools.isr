mod test_agent_tools

import tools

fn error_code(raw: str) -> i64
    uses [FS.Read]
{
    match tools_handle(raw) {
        Some(reply) => {
            match json_get(reply, "error") {
                Some(error) => {
                    match json_get_i64(error, "code") {
                        Some(code) => return code,
                        None => return 1,
                    }
                }
                None => return 0,
            }
        }
        None => return 2,
    }
}

pub fn test_document_names_stay_in_docs() {
    let names = ["../private/token", "a/b", "a\\b", "C:x", "guide.md", "", ".", "Guide"]
    for name in names {
        match tools_doc_path(name) {
            Ok(_) => assert(false),
            Err(_) => {}
        }
    }
    match tools_doc_path("guide") {
        Ok(path) => assert_str_eq(path, "docs/guide.md"),
        Err(_) => assert(false),
    }
}

pub fn test_unknown_tools_and_methods()
    uses [FS.Read]
{
    assert_eq(error_code("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"run_shell\"}}"), -32602)
    assert_eq(error_code("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"shutdown\"}"), -32601)
    assert_eq(error_code("nonsense"), -32700)
}

pub fn test_listing_and_notifications()
    uses [FS.Read]
{
    assert_eq(error_code("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"), 0)
    assert_eq(error_code("{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"}"), 2)
}
