use serde_json::{Value, json};

/// Ordered system outbounds for inclusion in a startup configuration.
pub fn system_outbounds() -> [Value; 2] {
    [
        json!({
            "tag": "sys/reject",
            "protocol": "blackhole",
            "settings": { "response": { "type": "none" } }
        }),
        json!({
            "tag": "sys/direct",
            "protocol": "freedom",
            "settings": { "domainStrategy": "AsIs" }
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_outbounds_place_blackhole_before_freedom() {
        let outbounds = system_outbounds();
        assert_eq!(outbounds[0]["tag"], "sys/reject");
        assert_eq!(outbounds[0]["protocol"], "blackhole");
        assert_eq!(outbounds[0]["settings"]["response"]["type"], "none");
        assert_eq!(outbounds[1]["tag"], "sys/direct");
        assert_eq!(outbounds[1]["protocol"], "freedom");
        assert_eq!(outbounds[1]["settings"]["domainStrategy"], "AsIs");
    }
}
