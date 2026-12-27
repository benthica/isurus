mod test_isurus_net_server
import lib

pub fn test_default_server_config() -> bool {
    let cfg = default_server_config()
    return match validate_server_config(cfg) {
        Ok(_) => true,
        Err(_) => false,
    }
}
