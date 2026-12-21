mod json_snapshot

pub fn snapshot_load(path: str) -> res[str, str]
    uses [FS.Read]
{
    let body = fs_read(path)?
    if !json_is_valid(body) {
        return Err("snapshot_load: invalid JSON")
    }
    return Ok(body)
}

pub fn snapshot_save(path: str, json: str) -> res[i64, str]
    uses [FS.Write]
{
    if !json_is_valid(json) {
        return Err("snapshot_save: invalid JSON")
    }
    return fs_write(path, json)
}
