use prost::Message;

#[derive(Clone, PartialEq, Message)]
pub struct TypedMessage {
    #[prost(string, tag = "1")]
    pub r#type: String,
    #[prost(bytes, tag = "2")]
    pub value: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct OutboundHandlerConfig {
    #[prost(string, tag = "1")]
    pub tag: String,
    #[prost(message, optional, tag = "2")]
    pub sender_settings: Option<TypedMessage>,
    #[prost(message, optional, tag = "3")]
    pub proxy_settings: Option<TypedMessage>,
    #[prost(int64, tag = "4")]
    pub expire: i64,
    #[prost(string, tag = "5")]
    pub comment: String,
}

#[derive(Clone, PartialEq, Message)]
struct SenderConfig {}

#[derive(Clone, PartialEq, Message)]
struct BlackholeResponse {
    #[prost(string, tag = "1")]
    response_type: String,
    #[prost(bytes, tag = "2")]
    custom_response_data: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
struct BlackholeConfig {
    #[prost(message, optional, tag = "1")]
    response: Option<BlackholeResponse>,
}

#[derive(Clone, PartialEq, Message)]
struct FreedomConfig {
    #[prost(int32, tag = "1")]
    domain_strategy: i32,
}

fn typed_message(name: &str, message: impl Message) -> TypedMessage {
    TypedMessage {
        r#type: name.to_owned(),
        value: message.encode_to_vec(),
    }
}

/// Official Xray `core.OutboundHandlerConfig` messages for the system outbounds.
pub fn system_outbound_protobuf() -> [OutboundHandlerConfig; 2] {
    let sender = || {
        Some(typed_message(
            "xray.app.proxyman.SenderConfig",
            SenderConfig {},
        ))
    };
    [
        OutboundHandlerConfig {
            tag: "sys/reject".to_owned(),
            sender_settings: sender(),
            proxy_settings: Some(typed_message(
                "xray.proxy.blackhole.Config",
                BlackholeConfig {
                    response: Some(BlackholeResponse {
                        response_type: "none".to_owned(),
                        custom_response_data: Vec::new(),
                    }),
                },
            )),
            expire: 0,
            comment: String::new(),
        },
        OutboundHandlerConfig {
            tag: "sys/direct".to_owned(),
            sender_settings: sender(),
            proxy_settings: Some(typed_message(
                "xray.proxy.freedom.Config",
                FreedomConfig { domain_strategy: 0 },
            )),
            expire: 0,
            comment: String::new(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_outbounds_have_official_typed_message_payloads() {
        let outbounds = system_outbound_protobuf();
        let encoded = outbounds[0].encode_to_vec();
        let decoded = OutboundHandlerConfig::decode(encoded.as_slice()).unwrap();
        assert_eq!(decoded.tag, "sys/reject");
        let sender = decoded.sender_settings.unwrap();
        assert_eq!(sender.r#type, "xray.app.proxyman.SenderConfig");
        SenderConfig::decode(sender.value.as_slice()).unwrap();
        let proxy = decoded.proxy_settings.unwrap();
        assert_eq!(proxy.r#type, "xray.proxy.blackhole.Config");
        let blackhole = BlackholeConfig::decode(proxy.value.as_slice()).unwrap();
        assert_eq!(blackhole.response.unwrap().response_type, "none");

        assert_eq!(outbounds[1].tag, "sys/direct");
        let proxy = outbounds[1].proxy_settings.as_ref().unwrap();
        assert_eq!(proxy.r#type, "xray.proxy.freedom.Config");
        assert_eq!(
            FreedomConfig::decode(proxy.value.as_slice())
                .unwrap()
                .domain_strategy,
            0
        );
    }
}
