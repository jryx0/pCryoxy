//! Loopback gRPC client for the pinned core's official control services.
//!
//! Messages mirror `proto/app/{proxyman,router,stats}/command/command.proto`
//! field for field. Outbound payloads are carried as the wire bytes produced by
//! the pinned core's own configuration builder and are never re-encoded here.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use bytes::Bytes;
use h2::client::{self, SendRequest};
use http::{HeaderMap, Request, StatusCode};
use plugin_sdk::error::CoreError;
use prost::Message;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::SecretBuf;
use crate::protocols::TypedMessage;

pub const REJECT_TAG: &str = "sys/reject";
pub const DIRECT_TAG: &str = "sys/direct";
pub const ROUTER_CONFIG_TYPE: &str = "xray.app.router.Config";

const ADD_OUTBOUND: &str = "/xray.app.proxyman.command.HandlerService/AddOutbound";
const REMOVE_OUTBOUND: &str = "/xray.app.proxyman.command.HandlerService/RemoveOutbound";
const LIST_OUTBOUNDS: &str = "/xray.app.proxyman.command.HandlerService/ListOutbounds";
const GET_BALANCER_INFO: &str = "/xray.app.router.command.RoutingService/GetBalancerInfo";
const OVERRIDE_BALANCER_TARGET: &str =
    "/xray.app.router.command.RoutingService/OverrideBalancerTarget";
const ADD_RULE: &str = "/xray.app.router.command.RoutingService/AddRule";
const LIST_RULE: &str = "/xray.app.router.command.RoutingService/ListRule";
const QUERY_STATS: &str = "/xray.app.stats.command.StatsService/QueryStats";

const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const FRAME_HEADER: usize = 5;

/// Outcome classes of one control call. `Unknown` means the request may have
/// reached the core, so the caller must read state back before acting again.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RpcError {
    /// The request was never sent.
    Unavailable,
    /// The request was sent and no definite answer arrived.
    Unknown,
    /// The core answered with a non-OK gRPC status; nothing was applied.
    Rejected(u32),
    /// The request violates a local invariant and was not sent.
    Forbidden,
    /// The answer was not a well-formed gRPC response.
    Protocol,
}

impl From<RpcError> for CoreError {
    fn from(error: RpcError) -> Self {
        match error {
            RpcError::Unavailable | RpcError::Protocol => Self::Unavailable,
            RpcError::Unknown => Self::DeadlineUnknown,
            RpcError::Rejected(_) | RpcError::Forbidden => Self::Rejected,
        }
    }
}

/// Outbounds this adapter may add or remove. System outbounds are never managed.
pub fn is_managed_tag(tag: &str) -> bool {
    tag.starts_with("pool/") || tag.starts_with("probe/")
}

/// One official `xray.core.OutboundHandlerConfig` in wire form.
pub struct EncodedOutbound {
    tag: String,
    wire: Zeroizing<Vec<u8>>,
}

impl EncodedOutbound {
    pub fn tag(&self) -> &str {
        &self.tag
    }
}

/// Outbounds and router configuration split out of an official `xray.core.Config`.
pub struct ConvertedConfig {
    pub outbounds: Vec<EncodedOutbound>,
    pub router: Option<TypedMessage>,
}

impl ConvertedConfig {
    pub fn parse(config: &[u8]) -> Result<Self, RpcError> {
        let mut outbounds = Vec::new();
        let mut router = None;
        let mut tags = BTreeSet::new();
        let mut position = 0;
        while let Some((number, field)) = next_field(config, &mut position)? {
            match (number, field) {
                (2, Field::Bytes(wire)) => {
                    let tag = outbound_tag(wire)?;
                    if tag.is_empty() || !tags.insert(tag.clone()) {
                        return Err(RpcError::Protocol);
                    }
                    outbounds.push(EncodedOutbound {
                        tag,
                        wire: Zeroizing::new(wire.to_vec()),
                    });
                }
                (4, Field::Bytes(wire)) => {
                    let app = TypedMessage::decode(wire).map_err(|_| RpcError::Protocol)?;
                    if app.r#type == ROUTER_CONFIG_TYPE {
                        if router.is_some() {
                            return Err(RpcError::Protocol);
                        }
                        router = Some(app);
                    }
                }
                _ => {}
            }
        }
        Ok(Self { outbounds, router })
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BalancerInfo {
    pub override_target: String,
    pub principle_targets: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RuleItem {
    pub tag: String,
    pub rule_tag: String,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StatCounter {
    pub name: String,
    pub value: i64,
}

#[derive(Clone, PartialEq, Message)]
struct Empty {}

#[derive(Clone, PartialEq, Message)]
struct RemoveOutboundRequest {
    #[prost(string, tag = "1")]
    tag: String,
}

#[derive(Clone, PartialEq, Message)]
struct GetBalancerInfoRequest {
    #[prost(string, tag = "1")]
    tag: String,
}

#[derive(Clone, PartialEq, Message)]
struct PrincipleTargetInfo {
    #[prost(string, repeated, tag = "1")]
    tag: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
struct OverrideInfo {
    #[prost(string, tag = "2")]
    target: String,
}

#[derive(Clone, PartialEq, Message)]
struct BalancerMsg {
    #[prost(message, optional, tag = "5")]
    r#override: Option<OverrideInfo>,
    #[prost(message, optional, tag = "6")]
    principle_target: Option<PrincipleTargetInfo>,
}

#[derive(Clone, PartialEq, Message)]
struct GetBalancerInfoResponse {
    #[prost(message, optional, tag = "1")]
    balancer: Option<BalancerMsg>,
}

#[derive(Clone, PartialEq, Message)]
struct OverrideBalancerTargetRequest {
    #[prost(string, tag = "1")]
    balancer_tag: String,
    #[prost(string, tag = "2")]
    target: String,
}

#[derive(Clone, PartialEq, Message)]
struct AddRuleRequest {
    #[prost(message, optional, tag = "1")]
    config: Option<TypedMessage>,
    #[prost(bool, tag = "2")]
    should_append: bool,
}

#[derive(Clone, PartialEq, Message)]
struct ListRuleItem {
    #[prost(string, tag = "1")]
    tag: String,
    #[prost(string, tag = "2")]
    rule_tag: String,
}

#[derive(Clone, PartialEq, Message)]
struct ListRuleResponse {
    #[prost(message, repeated, tag = "1")]
    rules: Vec<ListRuleItem>,
}

#[derive(Clone, PartialEq, Message)]
struct QueryStatsRequest {
    #[prost(string, tag = "1")]
    pattern: String,
    #[prost(bool, tag = "2")]
    reset: bool,
}

#[derive(Clone, PartialEq, Message)]
struct Stat {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(int64, tag = "2")]
    value: i64,
}

#[derive(Clone, PartialEq, Message)]
struct QueryStatsResponse {
    #[prost(message, repeated, tag = "1")]
    stat: Vec<Stat>,
}

enum Field<'a> {
    Scalar,
    Bytes(&'a [u8]),
}

fn read_varint(buffer: &[u8], position: &mut usize) -> Result<u64, RpcError> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *buffer.get(*position).ok_or(RpcError::Protocol)?;
        *position += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(RpcError::Protocol)
}

fn next_field<'a>(
    buffer: &'a [u8],
    position: &mut usize,
) -> Result<Option<(u32, Field<'a>)>, RpcError> {
    if *position == buffer.len() {
        return Ok(None);
    }
    let key = read_varint(buffer, position)?;
    let number = u32::try_from(key >> 3).map_err(|_| RpcError::Protocol)?;
    let skip = |position: &mut usize, length: usize| {
        let end = position.checked_add(length).ok_or(RpcError::Protocol)?;
        if end > buffer.len() {
            return Err(RpcError::Protocol);
        }
        let start = std::mem::replace(position, end);
        Ok(&buffer[start..end])
    };
    let field = match key & 7 {
        0 => {
            read_varint(buffer, position)?;
            Field::Scalar
        }
        1 => {
            skip(position, 8)?;
            Field::Scalar
        }
        2 => {
            let length = read_varint(buffer, position)?;
            let length = usize::try_from(length).map_err(|_| RpcError::Protocol)?;
            Field::Bytes(skip(position, length)?)
        }
        5 => {
            skip(position, 4)?;
            Field::Scalar
        }
        _ => return Err(RpcError::Protocol),
    };
    Ok(Some((number, field)))
}

fn outbound_tag(outbound: &[u8]) -> Result<String, RpcError> {
    let mut tag = String::new();
    let mut position = 0;
    while let Some((number, field)) = next_field(outbound, &mut position)? {
        if let (1, Field::Bytes(value)) = (number, field) {
            tag = std::str::from_utf8(value)
                .map_err(|_| RpcError::Protocol)?
                .to_owned();
        }
    }
    Ok(tag)
}

fn write_varint(buffer: &mut SecretBuf, mut value: u64) {
    while value >= 0x80 {
        buffer.extend(&[(value as u8) | 0x80]);
        value >>= 7;
    }
    buffer.extend(&[value as u8]);
}

fn frame(message: &impl Message) -> Bytes {
    let mut buffer = Vec::with_capacity(FRAME_HEADER + message.encoded_len());
    buffer.push(0);
    buffer.extend_from_slice(&(message.encoded_len() as u32).to_be_bytes());
    message
        .encode(&mut buffer)
        .expect("vector grows to fit the message");
    Bytes::from(buffer)
}

/// Frames `AddOutboundRequest { outbound = 1 }` around the untouched wire bytes.
fn add_outbound_frame(outbound: &EncodedOutbound) -> Result<Bytes, RpcError> {
    let mut body = SecretBuf::with_capacity(outbound.wire.len() + 16);
    body.extend(&[0x0a]);
    write_varint(&mut body, outbound.wire.len() as u64);
    body.extend(&outbound.wire);
    let length = u32::try_from(body.len()).map_err(|_| RpcError::Forbidden)?;
    let mut framed = SecretBuf::with_capacity(FRAME_HEADER + body.len());
    framed.extend(&[0]);
    framed.extend(&length.to_be_bytes());
    framed.extend(body.as_slice());
    Ok(Bytes::from_owner(framed.into_inner()))
}

fn unframe(body: &[u8]) -> Result<&[u8], RpcError> {
    let header = body.get(..FRAME_HEADER).ok_or(RpcError::Protocol)?;
    let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if header[0] != 0 || body.len() != FRAME_HEADER + length {
        return Err(RpcError::Protocol);
    }
    Ok(&body[FRAME_HEADER..])
}

fn grpc_status(headers: &HeaderMap) -> Option<Result<(), RpcError>> {
    let status = headers.get("grpc-status")?;
    Some(
        match status
            .to_str()
            .ok()
            .and_then(|text| text.parse::<u32>().ok())
        {
            Some(0) => Ok(()),
            Some(code) => Err(RpcError::Rejected(code)),
            None => Err(RpcError::Protocol),
        },
    )
}

/// One HTTP/2 connection to the core's loopback API listener.
pub struct ControlClient {
    sender: SendRequest<Bytes>,
    driver: JoinHandle<()>,
    port: u16,
    deadline: Duration,
}

/// Cloneable read-only handle for querying Xray stats counters without holding
/// mutable access to `ControlClient`.
#[derive(Clone)]
pub struct StatsClient {
    sender: SendRequest<Bytes>,
    port: u16,
    deadline: Duration,
}

impl Drop for ControlClient {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl StatsClient {
    /// Reads counters without resetting them.
    pub async fn query_stats(&self, pattern: &str) -> Result<Vec<StatCounter>, RpcError> {
        let body = call_with_sender(
            &self.sender,
            self.port,
            self.deadline,
            QUERY_STATS,
            frame(&QueryStatsRequest {
                pattern: pattern.to_owned(),
                reset: false,
            }),
        )
        .await?;
        let response = QueryStatsResponse::decode(unframe(body.as_slice())?)
            .map_err(|_| RpcError::Protocol)?;
        Ok(response
            .stat
            .into_iter()
            .map(|stat| StatCounter {
                name: stat.name,
                value: stat.value,
            })
            .collect())
    }
}

async fn call_with_sender(
    sender: &SendRequest<Bytes>,
    port: u16,
    deadline: Duration,
    path: &'static str,
    request: Bytes,
) -> Result<SecretBuf, RpcError> {
    let ready = timeout(deadline, sender.clone().ready()).await;
    let Ok(Ok(mut sender)) = ready else {
        return Err(RpcError::Unavailable);
    };
    let head = Request::post(format!("http://127.0.0.1:{port}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(|_| RpcError::Unavailable)?;
    let (response, mut stream) = sender
        .send_request(head, false)
        .map_err(|_| RpcError::Unavailable)?;
    stream
        .send_data(request, true)
        .map_err(|_| RpcError::Unknown)?;
    let exchange = async {
        let response = response.await.map_err(|_| RpcError::Unknown)?;
        let (head, mut body) = response.into_parts();
        if head.status != StatusCode::OK {
            return Err(RpcError::Protocol);
        }
        let mut received = SecretBuf::with_capacity(256);
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|_| RpcError::Unknown)?;
            if received.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(RpcError::Protocol);
            }
            received.extend(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        let trailers = body.trailers().await.map_err(|_| RpcError::Unknown)?;
        let status = trailers
            .as_ref()
            .and_then(grpc_status)
            .or_else(|| grpc_status(&head.headers))
            .ok_or(RpcError::Protocol)?;
        status.map(|()| received)
    };
    timeout(deadline, exchange)
        .await
        .unwrap_or(Err(RpcError::Unknown))
}

impl ControlClient {
    /// Connects to `127.0.0.1:port`; no other address can be reached.
    pub async fn connect(port: u16, deadline: Duration) -> Result<Self, RpcError> {
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let stream = timeout(deadline, TcpStream::connect(address))
            .await
            .map_err(|_| RpcError::Unavailable)?
            .map_err(|_| RpcError::Unavailable)?;
        stream
            .set_nodelay(true)
            .map_err(|_| RpcError::Unavailable)?;
        let (sender, connection) = timeout(deadline, client::handshake(stream))
            .await
            .map_err(|_| RpcError::Unavailable)?
            .map_err(|_| RpcError::Unavailable)?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self {
            sender,
            driver,
            port,
            deadline,
        })
    }

    pub fn set_deadline(&mut self, deadline: Duration) {
        self.deadline = deadline;
    }

    pub fn stats_client(&self) -> StatsClient {
        StatsClient {
            sender: self.sender.clone(),
            port: self.port,
            deadline: self.deadline,
        }
    }

    async fn call(&mut self, path: &'static str, request: Bytes) -> Result<SecretBuf, RpcError> {
        call_with_sender(&self.sender, self.port, self.deadline, path, request).await
    }

    async fn unary<Response: Message + Default>(
        &mut self,
        path: &'static str,
        request: &impl Message,
    ) -> Result<Response, RpcError> {
        let body = self.call(path, frame(request)).await?;
        Response::decode(unframe(body.as_slice())?).map_err(|_| RpcError::Protocol)
    }

    /// Registers a pool or probe outbound. System tags are refused locally.
    pub async fn add_outbound(&mut self, outbound: &EncodedOutbound) -> Result<(), RpcError> {
        if !is_managed_tag(outbound.tag()) {
            return Err(RpcError::Forbidden);
        }
        let body = self
            .call(ADD_OUTBOUND, add_outbound_frame(outbound)?)
            .await?;
        unframe(body.as_slice()).map(|_| ())
    }

    /// Removes a pool or probe outbound. `sys/reject` and `sys/direct` can never be removed.
    pub async fn remove_outbound(&mut self, tag: &str) -> Result<(), RpcError> {
        if !is_managed_tag(tag) {
            return Err(RpcError::Forbidden);
        }
        self.unary::<Empty>(
            REMOVE_OUTBOUND,
            &RemoveOutboundRequest {
                tag: tag.to_owned(),
            },
        )
        .await
        .map(|_| ())
    }

    /// Lists handler tags only; the settings in the response are discarded and erased.
    pub async fn list_outbound_tags(&mut self) -> Result<BTreeSet<String>, RpcError> {
        let body = self.call(LIST_OUTBOUNDS, frame(&Empty {})).await?;
        let response = unframe(body.as_slice())?;
        let mut tags = BTreeSet::new();
        let mut position = 0;
        while let Some((number, field)) = next_field(response, &mut position)? {
            if let (1, Field::Bytes(outbound)) = (number, field) {
                tags.insert(outbound_tag(outbound)?);
            }
        }
        Ok(tags)
    }

    /// Pins a balancer to one outbound. An empty target clears the override;
    /// `sys/direct` is refused so a proxy group can never leak to a direct exit.
    pub async fn override_balancer_target(
        &mut self,
        balancer_tag: &str,
        target: &str,
    ) -> Result<(), RpcError> {
        if !(target.is_empty() || target == REJECT_TAG || is_managed_tag(target)) {
            return Err(RpcError::Forbidden);
        }
        self.unary::<Empty>(
            OVERRIDE_BALANCER_TARGET,
            &OverrideBalancerTargetRequest {
                balancer_tag: balancer_tag.to_owned(),
                target: target.to_owned(),
            },
        )
        .await
        .map(|_| ())
    }

    pub async fn get_balancer_info(&mut self, tag: &str) -> Result<BalancerInfo, RpcError> {
        let response: GetBalancerInfoResponse = self
            .unary(
                GET_BALANCER_INFO,
                &GetBalancerInfoRequest {
                    tag: tag.to_owned(),
                },
            )
            .await?;
        let balancer = response.balancer.unwrap_or_default();
        Ok(BalancerInfo {
            override_target: balancer.r#override.unwrap_or_default().target,
            principle_targets: balancer.principle_target.unwrap_or_default().tag,
        })
    }

    pub async fn list_rule(&mut self) -> Result<Vec<RuleItem>, RpcError> {
        let response: ListRuleResponse = self.unary(LIST_RULE, &Empty {}).await?;
        Ok(response
            .rules
            .into_iter()
            .map(|rule| RuleItem {
                tag: rule.tag,
                rule_tag: rule.rule_tag,
            })
            .collect())
    }

    /// Submits a router configuration. `should_append = false` replaces every
    /// rule and rebuilds the balancers, which drops all overrides.
    pub async fn add_rule(
        &mut self,
        config: &TypedMessage,
        should_append: bool,
    ) -> Result<(), RpcError> {
        if config.r#type != ROUTER_CONFIG_TYPE {
            return Err(RpcError::Forbidden);
        }
        self.unary::<Empty>(
            ADD_RULE,
            &AddRuleRequest {
                config: Some(config.clone()),
                should_append,
            },
        )
        .await
        .map(|_| ())
    }

    /// Reads counters without resetting them.
    pub async fn query_stats(&mut self, pattern: &str) -> Result<Vec<StatCounter>, RpcError> {
        let response: QueryStatsResponse = self
            .unary(
                QUERY_STATS,
                &QueryStatsRequest {
                    pattern: pattern.to_owned(),
                    reset: false,
                },
            )
            .await?;
        Ok(response
            .stat
            .into_iter()
            .map(|stat| StatCounter {
                name: stat.name,
                value: stat.value,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::OutboundHandlerConfig;

    #[derive(Clone, PartialEq, Message)]
    struct CoreConfig {
        #[prost(message, repeated, tag = "2")]
        outbound: Vec<OutboundHandlerConfig>,
        #[prost(message, repeated, tag = "4")]
        app: Vec<TypedMessage>,
    }

    #[derive(Clone, PartialEq, Message)]
    struct AddOutboundRequest {
        #[prost(message, optional, tag = "1")]
        outbound: Option<OutboundHandlerConfig>,
    }

    fn outbound(tag: &str) -> OutboundHandlerConfig {
        OutboundHandlerConfig {
            tag: tag.to_owned(),
            sender_settings: None,
            proxy_settings: Some(TypedMessage {
                r#type: "xray.proxy.freedom.Config".to_owned(),
                value: vec![1, 2, 3],
            }),
            expire: 0,
            comment: String::new(),
        }
    }

    #[test]
    fn converted_config_keeps_outbound_wire_bytes_and_finds_router() {
        let pool = outbound("pool/1/7/3");
        let config = CoreConfig {
            outbound: vec![pool.clone(), outbound("probe/7/3")],
            app: vec![
                TypedMessage {
                    r#type: "xray.app.log.Config".to_owned(),
                    value: vec![9],
                },
                TypedMessage {
                    r#type: ROUTER_CONFIG_TYPE.to_owned(),
                    value: vec![4, 5],
                },
            ],
        };
        let converted = ConvertedConfig::parse(&config.encode_to_vec()).unwrap();
        assert_eq!(converted.outbounds.len(), 2);
        assert_eq!(converted.outbounds[0].tag(), "pool/1/7/3");
        assert_eq!(*converted.outbounds[0].wire, pool.encode_to_vec());
        assert_eq!(converted.router.unwrap().value, vec![4, 5]);

        let framed = add_outbound_frame(&converted.outbounds[0]).unwrap();
        let request = AddOutboundRequest::decode(unframe(&framed).unwrap()).unwrap();
        assert_eq!(request.outbound, Some(pool));
    }

    #[test]
    fn converted_config_rejects_duplicate_empty_or_truncated_outbounds() {
        let duplicate = CoreConfig {
            outbound: vec![outbound("pool/1/7/3"), outbound("pool/1/7/3")],
            app: Vec::new(),
        };
        assert!(ConvertedConfig::parse(&duplicate.encode_to_vec()).is_err());
        let untagged = CoreConfig {
            outbound: vec![outbound("")],
            app: Vec::new(),
        };
        assert!(ConvertedConfig::parse(&untagged.encode_to_vec()).is_err());
        let mut truncated = CoreConfig {
            outbound: vec![outbound("pool/1/7/3")],
            app: Vec::new(),
        }
        .encode_to_vec();
        truncated.pop();
        assert!(ConvertedConfig::parse(&truncated).is_err());
    }

    /// G 2026-12-16 §6's isolated repro: a decodable-looking child
    /// that consumed the input, exited 0 and wrote non-empty INVALID
    /// bytes. The parse is the judgment between "transported" and
    /// "convertible": arbitrary junk (not a valid field header, a
    /// field that overruns the buffer, an unknown-length mess) is
    /// refused here, so the conversion layer's `InvalidConfig` on a
    /// junk product is THIS refusal, not a guess. Complements the
    /// supervisor-layer junk test (which pins the typed error and the
    /// unrecorded state end-to-end).
    #[test]
    fn converted_config_rejects_arbitrary_junk_bytes() {
        // Not a valid protobuf start: 0xff keeps the varint key going
        // past the buffer end.
        assert!(ConvertedConfig::parse(&[0xff, 0xff]).is_err());
        // A length-delimited field whose length overruns the buffer.
        assert!(ConvertedConfig::parse(&[0x12, 0x10, 0x01]).is_err());
        // Printable ASCII junk ("not-a-protobuf"): 'n' = 0x6e is a
        // field 13, wire type 6 — reserved, refused.
        assert!(ConvertedConfig::parse(b"not-a-protobuf").is_err());
    }

    /// The same parser ACCEPTS a well-formed message it does not know
    /// (an unknown field is skipped, G: "无需求的空配置可以合法"): an
    /// empty-content product decodes to zero outbounds and no router.
    /// The content judgment stays with the caller's per-request
    /// checks — the parse only proves decodability.
    #[test]
    fn converted_config_accepts_unknown_fields_and_empty_content() {
        // Field 15, varint value 1: unknown to the parser, skipped.
        let parsed = ConvertedConfig::parse(&[0x78, 0x01]).unwrap();
        assert!(parsed.outbounds.is_empty());
        assert!(parsed.router.is_none());
        // The completely empty message: a legal empty configuration.
        let empty = ConvertedConfig::parse(&[]).unwrap();
        assert!(empty.outbounds.is_empty());
        assert!(empty.router.is_none());
    }

    #[test]
    fn frames_carry_one_uncompressed_message() {
        let framed = frame(&RemoveOutboundRequest {
            tag: "pool/1/7/3".to_owned(),
        });
        assert_eq!(framed[0], 0);
        let message = RemoveOutboundRequest::decode(unframe(&framed).unwrap()).unwrap();
        assert_eq!(message.tag, "pool/1/7/3");
        assert_eq!(unframe(&[0, 0, 0, 0, 0]).unwrap(), b"");
        assert!(unframe(&[1, 0, 0, 0, 0]).is_err());
        assert!(unframe(&[0, 0, 0, 0, 2, 1]).is_err());
        assert!(unframe(&[0, 0]).is_err());
    }

    #[test]
    fn only_pool_and_probe_tags_are_managed() {
        assert!(is_managed_tag("pool/1/7/3"));
        assert!(is_managed_tag("probe/7/3"));
        for tag in [REJECT_TAG, DIRECT_TAG, "api", "", "sys/other"] {
            assert!(!is_managed_tag(tag));
        }
    }

    #[test]
    fn unknown_outcome_is_never_reported_as_a_definite_failure() {
        assert!(matches!(
            CoreError::from(RpcError::Unknown),
            CoreError::DeadlineUnknown
        ));
        assert!(matches!(
            CoreError::from(RpcError::Rejected(2)),
            CoreError::Rejected
        ));
        assert!(matches!(
            CoreError::from(RpcError::Unavailable),
            CoreError::Unavailable
        ));
    }
}
