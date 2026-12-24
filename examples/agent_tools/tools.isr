mod tools

import jsonrpc
import yaml
import md
import diff

fn tools_text_result(text: str) -> str {
    let item = json_raw_object_2(json_raw_field_str("type", "text"), json_raw_field_str("text", text))
    return str_concat(str_concat("{\"content\":[", item), "],\"isError\":false}")
}

fn tools_string_arg(arguments: str, name: str) -> res[str, str] {
    match json_get_str(arguments, name) {
        Some(value) => return Ok(value),
        None => return Err(str_concat(name, " must be a string")),
    }
}

// A document name is one path segment without dots, so it can't leave docs/.
pub fn tools_doc_path(doc: str) -> res[str, str] {
    let allowed = "abcdefghijklmnopqrstuvwxyz0123456789-_"
    let size = str_len(doc)
    if size == 0 || size > 64 {
        return Err("invalid document name")
    }
    let mut i = 0
    while i < size {
        if !str_contains(allowed, str_slice(doc, i, i + 1)) {
            return Err("invalid document name")
        }
        i = i + 1
    }
    return Ok(str_concat(str_concat("docs/", doc), ".md"))
}

fn tools_load(arguments: str) -> res[str, str]
    uses [FS.Read]
{
    let doc = tools_string_arg(arguments, "doc")?
    let path = tools_doc_path(doc)?
    match fs_read(path) {
        Ok(text) => return Ok(text),
        Err(_) => return Err("document not found"),
    }
}

fn tools_outline(source: str) -> res[str, str] {
    let doc = md_front_matter(source)
    let mut meta = "null"
    if doc.found {
        match yaml_to_json(doc.yaml) {
            Ok(json) => meta = json,
            Err(e) => return Err(str_concat("front matter: ", yaml_error_text(e))),
        }
    }
    let headings = md_headings(source)
    let mut names: vec[str] = []
    let mut i = 0
    while i < headings.len() {
        names.push(json_quote(headings[i].text))
        i = i + 1
    }
    let list = str_concat(str_concat("[", str_join(names, ",")), "]")
    return Ok(json_raw_object_2(json_raw_field_raw("meta", meta), json_raw_field_raw("headings", list)))
}

// Returns a patch for a person to review. Nothing here can write a file.
fn tools_propose_edit(arguments: str, source: str) -> res[str, str] {
    let find = tools_string_arg(arguments, "find")?
    let replace = tools_string_arg(arguments, "replace")?
    let doc = tools_string_arg(arguments, "doc")?
    if str_len(find) == 0 {
        return Err("find must not be empty")
    }
    let parts = str_split(source, find)
    if parts.len() != 2 {
        return Err("find must match exactly once")
    }
    let edited = str_concat(str_concat(parts[0], replace), parts[1])
    let name = str_concat(doc, ".md")
    return Ok(diff_unified(source, edited, str_concat("a/", name), str_concat("b/", name), 3))
}

fn tools_run(name: str, arguments: str) -> res[str, str]
    uses [FS.Read]
{
    if str_eq(name, "read_doc") {
        return tools_load(arguments)
    }
    if str_eq(name, "render_doc") {
        let source = tools_load(arguments)?
        return Ok(md_to_html(source))
    }
    if str_eq(name, "outline_doc") {
        let source = tools_load(arguments)?
        return tools_outline(source)
    }
    if str_eq(name, "propose_edit") {
        let source = tools_load(arguments)?
        return tools_propose_edit(arguments, source)
    }
    return Err("unknown tool")
}

fn tools_list() -> str {
    let names = ["read_doc", "render_doc", "outline_doc", "propose_edit"]
    let mut items: vec[str] = []
    for name in names {
        items.push(str_concat(str_concat("{", json_raw_field_str("name", name)), "}"))
    }
    return str_concat(str_concat("{\"tools\":[", str_join(items, ",")), "]}")
}

fn tools_answer(request: RpcRequest) -> str
    uses [FS.Read]
{
    if str_eq(request.method, "tools/list") {
        return rpc_result(request.id, tools_list())
    }
    if !str_eq(request.method, "tools/call") {
        return rpc_error(request.id, rpc_method_not_found(), "method not found")
    }
    let name = match json_get_str(request.params, "name") {
        Some(value) => value,
        None => "",
    }
    let arguments = match json_get(request.params, "arguments") {
        Some(value) => value,
        None => "{}",
    }
    match tools_run(name, arguments) {
        Ok(text) => return rpc_result(request.id, tools_text_result(text)),
        Err(message) => return rpc_error(request.id, rpc_invalid_params(), message),
    }
}

// Handles one JSON-RPC message. Returns None when no reply is due.
pub fn tools_handle(raw: str) -> opt[str]
    uses [FS.Read]
{
    match rpc_parse_request(raw) {
        Ok(request) => {
            if rpc_is_notification(request) {
                return None
            }
            return Some(tools_answer(request))
        }
        Err(failure) => return Some(rpc_failure_json(failure)),
    }
}
