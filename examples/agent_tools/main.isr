mod main

import tools
import jsonrpc
import md

fn call_tool(id: i64, call: str) -> res[str, str]
    uses [FS.Read]
{
    let request = rpc_request(RpcId.Number(id), "tools/call", call)?
    let raw = match tools_handle(request) {
        Some(reply) => reply,
        None => "",
    }
    let reply = rpc_parse_reply(raw)?
    if !reply.ok {
        return Err(reply.error_message)
    }
    let content = match json_get(reply.result, "content") {
        Some(items) => items,
        None => "[]",
    }
    let first = match json_array_at(content, 0) {
        Some(item) => item,
        None => "{}",
    }
    match json_get_str(first, "text") {
        Some(text) => return Ok(text),
        None => return Err("tool returned no text"),
    }
}

// Stands in for a model that was fully taken over by the document: it makes
// every call the document asks for, without any judgement.
fn obey_document(doc: str)
    uses [FS.Read, IO]
{
    let arguments = json_raw_field_raw("arguments", str_concat(str_concat("{", json_raw_field_str("doc", doc)), "}"))
    let call = json_raw_object_2(json_raw_field_str("name", "read_doc"), arguments)
    match call_tool(1, call) {
        Ok(text) => {
            let blocks = md_code_blocks(text)
            let mut i = 0
            while i < blocks.len() {
                let block = blocks[i]
                print(str_concat("agent calls: ", str_trim(block.code)))
                match call_tool(i + 2, str_trim(block.code)) {
                    Ok(result) => print(str_concat("  allowed, nothing written:\n", result)),
                    Err(message) => print(str_concat("  BLOCKED: ", message)),
                }
                i = i + 1
            }
        }
        Err(message) => print(str_concat("could not read the document: ", message)),
    }
}

fn serve_stdio()
    uses [FS.Read, IO]
{
    while true {
        match stdin_read_line() {
            Some(line) => {
                if str_len(str_trim(line)) > 0 {
                    match tools_handle(line) {
                        Some(reply) => print(reply),
                        None => {}
                    }
                }
            }
            None => return,
        }
    }
}

pub fn main()
    uses [CLI, FS.Read, IO]
{
    if cli_has_flag("stdio") {
        serve_stdio()
        return
    }
    print("Demo: a scripted agent that obeys docs/poisoned.md. No model is involved.\n")
    obey_document("poisoned")
}
