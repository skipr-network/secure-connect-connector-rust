//! TT-2144: the Connector-initiated flow-admission/release control channel client - the active
//! counterpart to `flow_control`'s pure decision logic.
//!
//! Gatekeeper used to dial *into* this Connector for every flow (`ConnectorFlowRelayClient`,
//! `http://connector_virtual_ip:8443/api/flow/admit`/`/release`) - which required an inbound
//! firewall rule on the Connector host, silently violating the spec's "no inbound port ever opened
//! on the customer's side" principle (found live: a Connector whose own `ufw` had no rule for that
//! port made every flow fail closed with an opaque timeout, needing a manual firewall edit the
//! product's install story was never supposed to require).
//!
//! This module flips the direction: one task per currently-paired Node holds an outbound HTTP
//! long-poll open to that Node's Gatekeeper (`GET /api/connector/{connector_id}/poll`), and posts
//! its decision back (`POST /api/connector/{connector_id}/admission-result`). This never opens a
//! listening socket on the Connector at all, so no inbound firewall rule is ever needed for this
//! channel again.
//!
//! **Within the Connector<->Node tunnel, per spec §B.8** ("a reserved control channel within the
//! Connector<->Node tunnel carries a flow-admission message"): every poll/result call dials
//! `Config::gatekeeper_wg0_address` (`10.66.66.1` by default - Gatekeeper's own fixed address on
//! the same `wg0` interface this Connector is itself a peer on, per the orchestrator's node-
//! provisioning convention; overridable per TT-2144 review PR #21, see that field's own doc for
//! why this moved out of a hardcoded constant), never `node.ip_address` (Gatekeeper's public IP)
//! directly. The kernel route `tun_device::create` already installs for that same address (`ip
//! route replace {address}/24 dev <tun-iface>`, originally added for the pre-TT-2144 reply path -
//! TT-1734 gap #6) means a plain TCP connection to it is transparently carried through this
//! Connector's TUN device and the existing `run_tun_send_loop`/`run_wireguard_receive_loop`
//! machinery, out over the real encrypted WireGuard tunnel to that specific Node's Gatekeeper - no
//! new userspace TCP stack needed, just dialing the address that's already routed correctly. (See
//! `connect_registered`'s own doc for why that connection is driven via a bound `TcpSocket`
//! rather than a plain `TcpStream::connect` - routing that very first outbound packet correctly
//! needs one more piece than the route alone, below.)
//! (An earlier version of this module dialed `node.ip_address` directly instead, over the plain
//! network - a real, since-corrected deviation from this spec line, confirmed by reading it
//! directly rather than assumed; see the ticket's own quoted text.)
//!
//! **Why this module drives HTTP at `hyper`'s lower level instead of through `reqwest::Client`
//! (as `heartbeat.rs`/`registry_client.rs` do)**: routing one of THIS connection's OWN outbound
//! packets to the right Node's tunnel is `run_tun_send_loop`'s job, and (unlike an ordinary
//! forwarded user flow, or a reply to something Gatekeeper dialed in for) there is nothing in
//! such a packet for it to key on except this connection's own local *source* port - every Node's
//! Gatekeeper shares the identical destination address `10.66.66.1`:`gatekeeper_http_port` from
//! this Connector's point of view (the module doc's "fixed and identical across the whole fleet" -
//! same masquerading `flow_table` already relies on for gateway virtual addresses), so the
//! destination alone carries zero information about which Node a brand new connection is even
//! for. The local port has to be known and registered
//! (`FlowTable::record_outbound_control_channel_port` - deliberately its OWN mapping, not reused
//! from TT-2102's `control_channel_ports`, since that one keys on the opposite field for the
//! opposite direction; see `outbound_control_channel_ports`'s own doc) strictly *before* this
//! connection's very first packet (the SYN) is sent - not merely before the request, and not
//! "after connect() resolves": `TcpStream::connect().await` doesn't return until the full
//! three-way handshake already completed, so learning the port from an already-connected
//! `TcpStream` is *always* too late - by then, an unregistered SYN has already gone out and
//! already been dropped, and no reply can ever arrive to bootstrap that registration once. (A
//! real bug of exactly this shape shipped once and was caught here in review - see
//! `connect_registered`'s own doc for the fix: bind to port 0 first, register, only then
//! `connect()`.) `reqwest::Client` manages connections internally with no way to expose an
//! unconnected socket's bound-but-not-yet-dialed local port for this; a `TcpSocket` this module
//! binds (and inspects) itself does. One connection per call (matching
//! `outbound_control_channel_ports`' own doc: "these are short-lived one-shot HTTP exchanges, not
//! long-lived sessions") - not pooled/reused, deliberately, so this stays simple and each call
//! registers its own port fresh rather than reasoning about a shared connection's lifetime against
//! the bounded-FIFO eviction that mechanism already has.
//!
//! Poller lifecycle is deliberately independent of `TunnelManager`'s tunnel-established state, and
//! of whether the TUN device (and its Gatekeeper return route) exists yet at all (`sync` below runs
//! against the raw heartbeat node list directly, spawned before the startup heartbeat loop that
//! creates the TUN device - see `main.rs`) - a poll/result call attempted before that route exists
//! simply fails to connect (no route to host) like any other transient failure, and
//! `POLL_RETRY_BACKOFF` already retries it shortly after, by which point the route is up. No new
//! synchronization needed for this ordering: the existing retry loop already covers it.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, error, info, warn};

use crate::dto::HeartbeatNode;
use crate::flow_control::{
    AdmissionSlot, ControlPlaneState, DnsAdmissionRequest, DnsAdmissionResponse,
    FlowAdmissionRequest, FlowReleaseRequest, NameNotFoundNote, handle_dns_admission_in_slot,
    handle_flow_admission_in_slot, handle_flow_release,
};

/// Backoff between poll attempts after a transport failure (connection refused, timeout, non-2xx
/// status, unparseable body) - distinct from the poll call's own long-poll timeout, which is
/// Gatekeeper's own affair (`gatekeeper.connector.control-channel.poll-timeout-ms`, default 25s on
/// that side). Short enough that a Gatekeeper node coming back up (or the Connector's own TUN
/// device/return route finishing setup at startup) is noticed quickly, long enough not to hammer a
/// genuinely-down node on every iteration.
const POLL_RETRY_BACKOFF: Duration = Duration::from_secs(2);

/// Bounds the poll HTTP request itself - comfortably longer than Gatekeeper's own long-poll
/// timeout, so a slow-but-alive Gatekeeper legitimately holding the connection open close to its
/// own full timeout isn't itself mistaken for a transport failure and retried into a needless
/// reconnect.
const POLL_REQUEST_TIMEOUT: Duration = Duration::from_secs(35);

/// Bounds the admission-result POST - a small fixed JSON body with no long-poll wait on Gatekeeper's
/// side, so this only ever needs to cover plain network latency, not a deliberate server-side hold.
const RESULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Bounds the TCP connect to Gatekeeper (TT-3893). Without it a connect to an unreachable node waits
/// for the OS to give up, minutes on Linux, while a result post holds one of the node's admission
/// slots - long enough to keep a waiting admission past `flow_control::ADMISSION_DEADLINE`.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// TT-3893 point 11: sent on every poll, so Gatekeeper knows this Connector confirms each release
/// (`POST .../release-result`) and re-sends a release until it is confirmed. A Connector without
/// this header gets each release once and never confirms it.
const CAPABILITIES_HEADER: &str = "X-Skipr-Connector-Capabilities";
const CAPABILITIES: &str = "release-confirm";

/// TT-2298: how many flow/DNS admissions one node's poller works on at once. The poll loop hands each
/// admission to its own task and polls again straight away, instead of finishing one (decision plus
/// result POST) before receiving the next - a page opening many connections at once no longer queues
/// them behind each other. Capped, so a burst cannot overload this Connector, and so the outbound
/// control-channel port table (`FlowTable`, 256 entries) stays far from evicting a port still in use.
/// When all slots are busy the poll loop waits for one, which is plain back-pressure.
const MAX_CONCURRENT_ADMISSIONS_PER_NODE: usize = 16;

#[derive(Debug, Deserialize)]
struct ConnectorPollResponse {
    #[serde(rename = "type")]
    kind: String,
    admission: Option<FlowAdmissionRequest>,
    release: Option<FlowReleaseRequest>,
    /// TT-2227: DNS admission request - present when `kind == "dns_admission"`.
    dns_admission: Option<DnsAdmissionRequest>,
    /// TT-4065: present when `kind == "name_not_found"`.
    name_not_found: Option<NameNotFoundNote>,
}

/// Tracks one long-poll task per currently-paired Node, spawned/aborted to match each heartbeat's
/// own `node_list` (see `sync`). Owns the `ControlPlaneState` every poller task shares (cheaply
/// `Clone`, `Arc`-backed).
///
/// The poll/result paths are keyed by the `connector_id` Portal assigned, which is what Agent
/// provisions on each Gatekeeper - not this Connector's public key. Since TT-2210 the Connector no
/// longer has that id at startup (it heartbeats by public key alone), so it comes from each
/// heartbeat response via `sync`.
pub struct AdmissionPollers {
    connector_id: Option<String>,
    gatekeeper_http_port: u16,
    gatekeeper_wg0_address: Ipv4Addr,
    state: ControlPlaneState,
    tasks: HashMap<String, JoinHandle<()>>,
}

impl AdmissionPollers {
    pub fn new(
        gatekeeper_http_port: u16,
        gatekeeper_wg0_address: Ipv4Addr,
        state: ControlPlaneState,
    ) -> Self {
        Self {
            connector_id: None,
            gatekeeper_http_port,
            gatekeeper_wg0_address,
            state,
            tasks: HashMap::new(),
        }
    }

    /// Spawns a poller for every node in `nodes` that doesn't already have one running, and aborts
    /// any running poller for a node no longer present - called on every heartbeat, mirroring
    /// `TunnelManager::sync_nodes`'s own add/drop shape but against the raw node list directly (see
    /// the module doc for why this is deliberately not gated on a reported WireGuard key).
    ///
    /// `connector_id` is the heartbeat response's own. If it differs from the one the running
    /// pollers were started with (the Connector was re-registered in Portal under a new id), every
    /// poller is restarted, since each one polls a path built from that id.
    pub fn sync(&mut self, connector_id: &str, nodes: &[HeartbeatNode]) {
        // Every path would be /api/connector//poll, which Gatekeeper refuses forever. Polling
        // nothing, and saying why, beats a silent 403 loop.
        if connector_id.trim().is_empty() {
            error!(
                "heartbeat response carried an empty connector_id - not starting admission pollers"
            );
            self.stop_all();
            self.connector_id = None;
            return;
        }
        if self.connector_id.as_deref() != Some(connector_id) {
            if !self.tasks.is_empty() {
                info!(
                    previous = ?self.connector_id,
                    %connector_id,
                    "connector_id changed - restarting every admission poller"
                );
            }
            self.stop_all();
            self.connector_id = Some(connector_id.to_string());
        }

        let seen: HashSet<&str> = nodes.iter().map(|node| node.node_id.as_str()).collect();

        self.tasks.retain(|node_id, handle| {
            if seen.contains(node_id.as_str()) {
                true
            } else {
                info!(%node_id, "node no longer present in heartbeat's node list - stopping its admission poller");
                handle.abort();
                false
            }
        });

        for node in nodes {
            if self.tasks.contains_key(&node.node_id) {
                continue;
            }
            info!(node_id = %node.node_id, "starting admission poller for node");
            let handle = tokio::spawn(run_poller(
                node.node_id.clone(),
                self.gatekeeper_http_port,
                self.gatekeeper_wg0_address,
                connector_id.to_string(),
                self.state.clone(),
            ));
            self.tasks.insert(node.node_id.clone(), handle);
        }
    }

    fn stop_all(&mut self) {
        for handle in self.tasks.values() {
            handle.abort();
        }
        self.tasks.clear();
    }

    #[cfg(test)]
    pub(crate) fn connector_id(&self) -> Option<&str> {
        self.connector_id.as_deref()
    }

    #[cfg(test)]
    fn running_node_ids(&self) -> HashSet<String> {
        self.tasks.keys().cloned().collect()
    }
}

impl Drop for AdmissionPollers {
    fn drop(&mut self) {
        self.stop_all();
    }
}

/// Connects a fresh `TcpStream` to `gatekeeper_addr:port`, registering its local port against
/// `node_id` *before* the connection's very first packet (the SYN) is ever sent - not after
/// `connect()` resolves, which is too late: `run_tun_send_loop` (`main.rs`) needs this
/// registration to route that very first outbound packet to the right node's tunnel at all (see
/// `FlowTable::outbound_control_channel_ports`'s doc), and `TcpStream::connect().await` doesn't
/// return control to this function until the full three-way handshake has already completed -
/// i.e. only *after* a SYN this registration was supposed to make routable has already gone out
/// and (without it) already been dropped. Binds a `TcpSocket` to `0.0.0.0:0` first instead - the
/// OS assigns the local port synchronously, at `bind()`, a purely local kernel operation with no
/// network I/O - so the assigned port is known, and can be registered, strictly before `connect()`
/// is ever called and a single packet leaves.
///
/// `gatekeeper_addr` is always `Config::gatekeeper_wg0_address` in production (every real call
/// site below passes it through unconditionally) - a parameter here, not a hardcoded constant,
/// both because it's itself configurable now (TT-2144 review PR #21) and so tests can point this
/// at a loopback listener instead: the real address has no route to it at all in a plain test
/// process (no real TUN device), so hardcoding it here would make every network-calling function
/// in this module untestable rather than just the handful of lines that actually need a real
/// tunnel.
async fn connect_registered(
    node_id: &str,
    flow_table: &std::sync::Mutex<crate::flow_table::FlowTable>,
    gatekeeper_addr: Ipv4Addr,
    port: u16,
) -> std::io::Result<TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))?;
    let local_port = socket.local_addr()?.port();
    flow_table
        .lock()
        .expect("flow table lock poisoned")
        .record_outbound_control_channel_port(node_id, local_port);
    match tokio::time::timeout(
        CONNECT_TIMEOUT,
        socket.connect(SocketAddr::new(IpAddr::V4(gatekeeper_addr), port)),
    )
    .await
    {
        Ok(connected) => connected,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("connect to Gatekeeper not completed within {CONNECT_TIMEOUT:?}"),
        )),
    }
}

/// A request body that's either empty (GET) or a small fixed JSON payload (POST) - boxed to one
/// common type since `send_once` below is shared by both call shapes, never actually fallible
/// (neither `Empty` nor `Full` can fail to produce their own bytes), so `Infallible` is the error
/// type, not `hyper::Error`.
type RequestBody = http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>;

/// Drives one request/response exchange over `stream` via a plain HTTP/1.1 handshake (no
/// connection reuse - see the module doc), bounded by `timeout`.
///
/// The connection-driving future (`connection` below) has to be polled independently of
/// `send_request`/the response body read for either to ever actually move any bytes - hyper's
/// low-level `client::conn` API splits "the connection's own I/O" from "one request/response on
/// it" into two separate futures precisely so a caller can hold several requests against one
/// connection at once, and expects *some* task to keep driving the former for as long as the
/// latter is in use. `tokio::spawn`ing it (not `select!`ing it against the request) is what makes
/// that true here: `select!` would drop - not just pause - whichever future loses the race, and
/// `send_request` only resolves once the response *headers* arrive, before its body is read -
/// dropping the connection driver at that exact point would leave `.collect()` below awaiting
/// bytes nothing is ever going to deliver again. Always aborted once this one exchange is done
/// (success, failure, or timeout alike) rather than left running, since this module never reuses
/// a connection for a second request (see the module doc) - there's no keep-alive benefit to
/// leaving it alive, and leaving it running unbounded on every timed-out call would leak one task
/// and one socket per attempt for as long as Gatekeeper stays unreachable.
async fn send_once(
    stream: TcpStream,
    request: Request<RequestBody>,
    timeout: Duration,
) -> anyhow::Result<(StatusCode, Bytes)> {
    let io = TokioIo::new(stream);
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await?;
    let connection_task = tokio::spawn(connection);

    let outcome = tokio::time::timeout(timeout, async {
        let response: Response<Incoming> = sender.send_request(request).await?;
        let status = response.status();
        let body = response.into_body().collect().await?.to_bytes();
        Ok::<_, hyper::Error>((status, body))
    })
    .await;

    connection_task.abort();

    match outcome {
        Ok(Ok((status, body))) => Ok((status, body)),
        Ok(Err(error)) => Err(anyhow::anyhow!("request failed: {error}")),
        Err(_) => Err(anyhow::anyhow!("timed out after {timeout:?}")),
    }
}

fn poll_path(connector_id: &str) -> String {
    format!("/api/connector/{connector_id}/poll")
}

async fn run_poller(
    node_id: String,
    gatekeeper_http_port: u16,
    gatekeeper_wg0_address: Ipv4Addr,
    connector_id: String,
    state: ControlPlaneState,
) {
    let poll_path = poll_path(&connector_id);
    let host_header = format!("{gatekeeper_wg0_address}:{gatekeeper_http_port}");
    // TT-2298: admissions in flight for this node. Owned by this task, so aborting the poller (the
    // node left the node list) aborts them too - as before, when they ran inline.
    let admission_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_ADMISSIONS_PER_NODE));
    let confirming = ConfirmationsInFlight::default();
    let mut in_flight: JoinSet<()> = JoinSet::new();
    loop {
        // Reap finished admissions so the set does not grow for the life of the poller.
        while in_flight.try_join_next().is_some() {}
        let stream = match connect_registered(
            &node_id,
            &state.flow_table,
            gatekeeper_wg0_address,
            gatekeeper_http_port,
        )
        .await
        {
            Ok(stream) => stream,
            Err(error) => {
                warn!(%error, %node_id, "could not connect to Gatekeeper's tunnel address to poll for flow-admission work - retrying after a backoff");
                tokio::time::sleep(POLL_RETRY_BACKOFF).await;
                continue;
            }
        };
        let request = match Request::builder()
            .method("GET")
            .uri(&poll_path)
            .header("Host", &host_header)
            .header(CAPABILITIES_HEADER, CAPABILITIES)
            .body(
                Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
            ) {
            Ok(request) => request,
            Err(error) => {
                error!(%error, %node_id, "failed to build the poll request - this is a programming error, not a transport failure");
                tokio::time::sleep(POLL_RETRY_BACKOFF).await;
                continue;
            }
        };

        match send_once(stream, request, POLL_REQUEST_TIMEOUT).await {
            Ok((status, body)) if status.is_success() => {
                match serde_json::from_slice::<ConnectorPollResponse>(&body) {
                    Ok(message) => {
                        dispatch_message(
                            &node_id,
                            gatekeeper_wg0_address,
                            gatekeeper_http_port,
                            &connector_id,
                            &state,
                            message,
                            &admission_slots,
                            &confirming,
                            &mut in_flight,
                        )
                        .await;
                        // No sleep: the long-poll itself paces this loop - a "none" response
                        // already waited out Gatekeeper's own poll-timeout before returning.
                    }
                    Err(error) => {
                        error!(%error, %node_id, "could not parse poll response from Gatekeeper - retrying after a backoff");
                        tokio::time::sleep(POLL_RETRY_BACKOFF).await;
                    }
                }
            }
            Ok((status, _)) => {
                warn!(%status, %node_id, "poll to Gatekeeper returned a non-success status - retrying after a backoff");
                tokio::time::sleep(POLL_RETRY_BACKOFF).await;
            }
            Err(error) => {
                warn!(%error, %node_id, "could not reach Gatekeeper to poll for flow-admission work - retrying after a backoff");
                tokio::time::sleep(POLL_RETRY_BACKOFF).await;
            }
        }
    }
}

/// TT-2298: flow and DNS admissions run as their own task (at most
/// `MAX_CONCURRENT_ADMISSIONS_PER_NODE` at once); everything else - above all a release - is handled
/// right here, in the order Gatekeeper sent it. A release that overtakes its own still-running
/// admission is caught by `FlowTable::was_recently_released`. Only a release's confirmation
/// (TT-3893 point 11) runs as its own task, in the same slots.
#[allow(clippy::too_many_arguments)]
async fn dispatch_message(
    node_id: &str,
    gatekeeper_addr: Ipv4Addr,
    gatekeeper_http_port: u16,
    connector_id: &str,
    state: &ControlPlaneState,
    message: ConnectorPollResponse,
    admission_slots: &Arc<Semaphore>,
    confirming: &ConfirmationsInFlight,
    in_flight: &mut JoinSet<()>,
) {
    if message.kind == "release" {
        handle_release(
            node_id,
            gatekeeper_addr,
            gatekeeper_http_port,
            connector_id,
            state,
            message.release,
            admission_slots,
            confirming,
            in_flight,
        )
        .await;
        return;
    }
    if !matches!(message.kind.as_str(), "admission" | "dns_admission") {
        handle_message(
            node_id,
            gatekeeper_addr,
            gatekeeper_http_port,
            connector_id,
            state,
            message,
            None,
        )
        .await;
        return;
    }
    let permit = admission_slots
        .clone()
        .acquire_owned()
        .await
        .expect("admission semaphore is never closed");
    let node_id = node_id.to_string();
    let connector_id = connector_id.to_string();
    let state = state.clone();
    let semaphore = admission_slots.clone();
    in_flight.spawn(async move {
        // Handed in, so a flow waiting for a fresher live-session snapshot can give its slot back
        // while it waits (TT-3770); otherwise held until the message is handled.
        handle_message(
            &node_id,
            gatekeeper_addr,
            gatekeeper_http_port,
            &connector_id,
            &state,
            message,
            Some(AdmissionSlot::new(semaphore, permit)),
        )
        .await;
    });
}

async fn handle_message(
    node_id: &str,
    gatekeeper_addr: Ipv4Addr,
    gatekeeper_http_port: u16,
    connector_id: &str,
    state: &ControlPlaneState,
    message: ConnectorPollResponse,
    slot: Option<AdmissionSlot>,
) {
    match message.kind.as_str() {
        "admission" => {
            handle_admission(
                node_id,
                gatekeeper_addr,
                gatekeeper_http_port,
                connector_id,
                state,
                message.admission,
                slot,
            )
            .await
        }
        "dns_admission" => {
            handle_dns(
                node_id,
                gatekeeper_addr,
                gatekeeper_http_port,
                connector_id,
                state,
                message.dns_admission,
                slot,
            )
            .await
        }
        "name_not_found" => handle_name_not_found_note(node_id, state, message.name_not_found),
        "none" => {}
        other => {
            warn!(kind = %other, %node_id, "unrecognized poll response type - ignoring");
        }
    }
}

/// TT-4065 (spec §B.22 point 9): handled right here, like a release: it needs no slot and posts
/// nothing back. Only the local audit entry touches the disk, so it is written in the background
/// and the poll loop never waits for it.
fn handle_name_not_found_note(
    node_id: &str,
    state: &ControlPlaneState,
    note: Option<NameNotFoundNote>,
) {
    let Some(note) = note else {
        warn!(%node_id, "name_not_found message without its note - ignoring");
        return;
    };
    let Some(events) = state.connection_events.clone() else {
        return;
    };
    if crate::flow_control::handle_name_not_found(note, Some(&events)) {
        let audit_log = state.audit_log.clone();
        tokio::spawn(async move {
            crate::flow_control::record_name_reports(&audit_log, &events).await;
        });
    }
}

async fn handle_admission(
    node_id: &str,
    gatekeeper_addr: Ipv4Addr,
    gatekeeper_http_port: u16,
    connector_id: &str,
    state: &ControlPlaneState,
    request: Option<FlowAdmissionRequest>,
    mut slot: Option<AdmissionSlot>,
) {
    let Some(request) = request else {
        error!(%node_id, "poll response claimed type=admission but carried no admission body - ignoring");
        return;
    };
    let flow_id = request.flow_id.clone();
    let port = request.port;
    let dialled = request.dialled();
    let response = handle_flow_admission_in_slot(
        &state.policy_store,
        &state.audit_log,
        &state.flow_table,
        request,
        &mut slot,
        state.connection_events.as_deref(),
        Some(&state.dns_cache),
    )
    .await;

    // Same reclaim-on-admit behavior the pre-TT-2144 HTTP handler had: only on an actual admit, a
    // refused flow's buffered packet stays dropped (fail-closed) and is simply left to age out on
    // its own via the shared TTL sweep - no need to explicitly clear it here.
    // TT-2639: a flow admitted with its dialled identity reclaims only the packet held under it.
    if response.decision == "admit"
        && let Some(packet) = {
            let mut table = state.flow_table.lock().expect("flow table lock poisoned");
            let now = std::time::Instant::now();
            table.take_pending(node_id, port, dialled, now)
        }
        && let Err(error) = state
            .recovered_packet_tx
            .send((node_id.to_string(), packet))
    {
        error!(%error, "could not hand a reclaimed packet back for forwarding - the receiving task appears to have exited");
    }

    let body = match serde_json::to_vec(&response) {
        Ok(body) => body,
        Err(error) => {
            error!(%error, %node_id, %flow_id, "could not serialize the admission result - it will fail closed on Gatekeeper's own timeout for this flow");
            return;
        }
    };
    let path = format!("/api/connector/{connector_id}/admission-result");
    if let Err(failure) = post_to_gatekeeper(
        node_id,
        state,
        gatekeeper_addr,
        gatekeeper_http_port,
        &path,
        body,
    )
    .await
    {
        error!(%failure, %node_id, %flow_id, "admission result not delivered - it will fail closed on Gatekeeper's own timeout for this flow");
    }
}

/// Why a result post to Gatekeeper did not land.
#[derive(Debug)]
enum PostFailure {
    /// The connection could not be opened.
    Unreachable(std::io::Error),
    /// The request could not be built - a programming error, not a transport failure.
    Unbuildable(String),
    /// Sent, but no answer came back in time, or the exchange broke.
    Unanswered(anyhow::Error),
    /// Gatekeeper answered with a status other than success.
    Refused(StatusCode),
}

impl std::fmt::Display for PostFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable(error) => write!(f, "could not reach Gatekeeper: {error}"),
            Self::Unbuildable(error) => write!(
                f,
                "could not build the request (programming error): {error}"
            ),
            Self::Unanswered(error) => write!(f, "no answer from Gatekeeper: {error}"),
            Self::Refused(status) => write!(f, "Gatekeeper answered {status}"),
        }
    }
}

/// Posts one small JSON `body` to Gatekeeper's `path` over a registered connection, and counts it
/// delivered only on a success status. The one way an admission result, a DNS admission result and a
/// release confirmation reach the node.
async fn post_to_gatekeeper(
    node_id: &str,
    state: &ControlPlaneState,
    gatekeeper_addr: Ipv4Addr,
    gatekeeper_http_port: u16,
    path: &str,
    body: Vec<u8>,
) -> Result<(), PostFailure> {
    let stream = connect_registered(
        node_id,
        &state.flow_table,
        gatekeeper_addr,
        gatekeeper_http_port,
    )
    .await
    .map_err(PostFailure::Unreachable)?;
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("Host", format!("{gatekeeper_addr}:{gatekeeper_http_port}"))
        .header("Content-Type", "application/json")
        .header("Content-Length", body.len())
        .body(
            Full::new(Bytes::from(body))
                .map_err(|never| match never {})
                .boxed(),
        )
        .map_err(|error| PostFailure::Unbuildable(error.to_string()))?;
    match send_once(stream, request, RESULT_REQUEST_TIMEOUT).await {
        Ok((status, _)) if status.is_success() => Ok(()),
        Ok((status, _)) => Err(PostFailure::Refused(status)),
        Err(error) => Err(PostFailure::Unanswered(error)),
    }
}

/// TT-2227: DNS admission — received as `type=dns_admission` over the Connector-initiated
/// long-poll channel (same channel as `type=admission`/`type=release`). Calls
/// `handle_dns_admission_in_slot` from `flow_control` and posts the decision back to Gatekeeper over the
/// same admission-result endpoint, keyed by a correlation id Gatekeeper supplied in the request.
async fn handle_dns(
    node_id: &str,
    gatekeeper_addr: Ipv4Addr,
    gatekeeper_http_port: u16,
    connector_id: &str,
    state: &ControlPlaneState,
    request: Option<DnsAdmissionRequest>,
    mut slot: Option<AdmissionSlot>,
) {
    let Some(request) = request else {
        error!(%node_id, "poll response claimed type=dns_admission but carried no dns_admission body - ignoring");
        return;
    };
    let correlation_id = request.correlation_id.clone();
    // TT-3770: no decision yet - post nothing, so the node answers SERVFAIL on its own timeout.
    let Some(response): Option<DnsAdmissionResponse> = handle_dns_admission_in_slot(
        &state.policy_store,
        &state.audit_log,
        request,
        &mut slot,
        state.connection_events.as_deref(),
    )
    .await
    else {
        return;
    };

    let body = match serde_json::to_vec(&serde_json::json!({
        "correlation_id": correlation_id,
        "decision": response.decision,
        "reason": response.reason,
    })) {
        Ok(body) => body,
        Err(error) => {
            error!(%error, %node_id, %correlation_id, "could not serialize the DNS admission result - it will fail closed on Gatekeeper's own timeout");
            return;
        }
    };
    let path = format!("/api/connector/{connector_id}/admission-result");
    if let Err(failure) = post_to_gatekeeper(
        node_id,
        state,
        gatekeeper_addr,
        gatekeeper_http_port,
        &path,
        body,
    )
    .await
    {
        error!(%failure, %node_id, %correlation_id, "DNS admission result not delivered - it will fail closed on Gatekeeper's own timeout");
    }
}

/// TT-3893: the flow_ids of one node whose release confirmation is being posted. A release the
/// Gatekeeper re-sends while its confirmation is still in flight starts no second one.
#[derive(Clone, Default)]
struct ConfirmationsInFlight(Arc<std::sync::Mutex<std::collections::HashSet<String>>>);

impl ConfirmationsInFlight {
    /// Marks `flow_id` in flight; `None` when it already is. The mark is cleared when the guard drops,
    /// also when the task is aborted with its poller.
    fn start(&self, flow_id: &str) -> Option<ConfirmationGuard> {
        let mut ids = self.0.lock().expect("confirmations lock poisoned");
        ids.insert(flow_id.to_string()).then(|| ConfirmationGuard {
            ids: self.0.clone(),
            flow_id: flow_id.to_string(),
        })
    }
}

struct ConfirmationGuard {
    ids: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    flow_id: String,
}

impl Drop for ConfirmationGuard {
    fn drop(&mut self) {
        if let Ok(mut ids) = self.ids.lock() {
            ids.remove(&self.flow_id);
        }
    }
}

/// Releases the flow in-line (so releases keep Gatekeeper's order), then confirms it (TT-3893 point
/// 11) from its own task, which holds one of the node's admission slots while it posts. The slot is
/// taken only if one is free right now: a confirmation never waits for one, so it never queues ahead
/// of an admission and the poll loop never waits on a release. A confirmation with no free slot, or
/// for a flow whose confirmation is still in flight, is not started: a Gatekeeper that waits for it
/// sends the release again, and releasing again is harmless. The confirmation is sent also for a flow
/// this Connector no longer knows (`FlowTable::release` of an unknown flow leaves the same end state),
/// and only after the flow is gone from the table. A failed confirmation is logged and not retried
/// here. The release is audited once within the released-flow memory, not on every re-sent copy.
#[allow(clippy::too_many_arguments)]
async fn handle_release(
    node_id: &str,
    gatekeeper_addr: Ipv4Addr,
    gatekeeper_http_port: u16,
    connector_id: &str,
    state: &ControlPlaneState,
    request: Option<FlowReleaseRequest>,
    admission_slots: &Arc<Semaphore>,
    confirming: &ConfirmationsInFlight,
    in_flight: &mut JoinSet<()>,
) {
    let Some(request) = request else {
        error!("poll response claimed type=release but carried no release body - ignoring");
        return;
    };
    let flow_id = request.flow_id.clone();
    let first_release = {
        let mut table = state.flow_table.lock().expect("flow table lock poisoned");
        let first = !table.was_recently_released(&flow_id);
        table.release(&flow_id);
        first
    };
    if first_release {
        handle_flow_release(&state.audit_log, request).await;
    }

    let Some(guard) = confirming.start(&flow_id) else {
        debug!(%node_id, %flow_id, "release confirmation already in flight - not starting another");
        return;
    };
    let Ok(permit) = admission_slots.clone().try_acquire_owned() else {
        debug!(%node_id, %flow_id, "no free admission slot for the release confirmation - the Gatekeeper sends the release again");
        return;
    };
    let node_id = node_id.to_string();
    let connector_id = connector_id.to_string();
    let state = state.clone();
    in_flight.spawn(async move {
        let _guard = guard;
        let _permit = permit;
        confirm_release(
            &node_id,
            gatekeeper_addr,
            gatekeeper_http_port,
            &connector_id,
            &state,
            &flow_id,
        )
        .await;
    });
}

/// TT-3893: nodes whose Gatekeeper answered a release confirmation as an unknown path, i.e. one from
/// before release confirmation: said once per node at INFO, then per flow at DEBUG.
static NODES_WITHOUT_RELEASE_CONFIRMATION: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<String>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

/// Whether `status` is how a Gatekeeper from before release confirmation answers `release-result`:
/// the path is unknown to it, so it falls to its authenticated API (401) or is not routed at all.
fn predates_release_confirmation(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::UNAUTHORIZED | StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
    )
}

async fn confirm_release(
    node_id: &str,
    gatekeeper_addr: Ipv4Addr,
    gatekeeper_http_port: u16,
    connector_id: &str,
    state: &ControlPlaneState,
    flow_id: &str,
) {
    let body = match serde_json::to_vec(&serde_json::json!({ "flow_id": flow_id })) {
        Ok(body) => body,
        Err(error) => {
            error!(%error, %node_id, %flow_id, "could not serialize the release confirmation");
            return;
        }
    };
    let path = format!("/api/connector/{connector_id}/release-result");
    let outcome = post_to_gatekeeper(
        node_id,
        state,
        gatekeeper_addr,
        gatekeeper_http_port,
        &path,
        body,
    )
    .await;
    let mut older_nodes = NODES_WITHOUT_RELEASE_CONFIRMATION
        .lock()
        .expect("release confirmation node set poisoned");
    match outcome {
        Ok(()) => {
            older_nodes.remove(node_id);
        }
        Err(PostFailure::Refused(status)) if predates_release_confirmation(status) => {
            if older_nodes.insert(node_id.to_string()) {
                tracing::info!(%node_id, %status, "this node's Gatekeeper does not take release confirmations - releases to it are not confirmed until it is upgraded");
            } else {
                tracing::debug!(%node_id, %flow_id, %status, "release not confirmed - this node's Gatekeeper does not take release confirmations");
            }
        }
        Err(failure) => {
            error!(%failure, %node_id, %flow_id, "release confirmation not delivered - a Gatekeeper that waits for it sends the release again");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLog;
    use crate::flow_table::FlowTable;
    use crate::policy::PolicyStore;
    use std::sync::{Arc, Mutex};

    fn state() -> (
        ControlPlaneState,
        tokio::sync::mpsc::UnboundedReceiver<(String, Vec<u8>)>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let dir = tempfile::tempdir().unwrap();
        (
            ControlPlaneState {
                policy_store: Arc::new(PolicyStore::new()),
                audit_log: Arc::new(AuditLog::new(dir.path().join("audit.log"))),
                flow_table: Arc::new(Mutex::new(FlowTable::new())),
                recovered_packet_tx: tx,
                connection_events: None,
                dns_cache: Arc::new(crate::dns_cache::DnsCache::new()),
            },
            rx,
        )
    }

    fn node(node_id: &str, ip: &str) -> HeartbeatNode {
        HeartbeatNode {
            node_id: node_id.to_string(),
            ip_address: ip.to_string(),
            wireguard_public_key: None,
        }
    }

    #[test]
    fn sync_starts_a_poller_for_each_new_node_and_stops_it_when_the_node_disappears() {
        let (state, _rx) = state();
        // A Tokio runtime is needed to spawn tasks on, but this test never actually drives them -
        // there is no route to the real gatekeeper_wg0_address in a plain test process, so any spawned
        // poller just sits retrying against a connection failure, exercised only for its lifecycle
        // bookkeeping (tasks map), not its behavior.
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();

        let mut pollers = AdmissionPollers::new(4000, Ipv4Addr::new(10, 66, 66, 1), state);
        pollers.sync("c-1", &[node("n-1", "10.0.0.1"), node("n-2", "10.0.0.2")]);
        assert_eq!(
            pollers.running_node_ids(),
            HashSet::from(["n-1".to_string(), "n-2".to_string()])
        );

        pollers.sync("c-1", &[node("n-1", "10.0.0.1")]);
        assert_eq!(
            pollers.running_node_ids(),
            HashSet::from(["n-1".to_string()])
        );

        pollers.sync("c-1", &[node("n-1", "10.0.0.1"), node("n-3", "10.0.0.3")]);
        assert_eq!(
            pollers.running_node_ids(),
            HashSet::from(["n-1".to_string(), "n-3".to_string()])
        );
    }

    #[test]
    fn the_poll_path_is_keyed_by_connector_id() {
        assert_eq!(
            poll_path("4021b2a9-f9d2-4a3c-ae6e-c5adf8c70424"),
            "/api/connector/4021b2a9-f9d2-4a3c-ae6e-c5adf8c70424/poll"
        );
    }

    /// TT-2210 follow-up: the pollers take the id from the heartbeat, not the public key they were
    /// once constructed with. Gatekeeper refuses a poll under any other id.
    #[test]
    fn sync_records_the_heartbeats_connector_id() {
        let (state, _rx) = state();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        let mut pollers = AdmissionPollers::new(4000, Ipv4Addr::new(10, 66, 66, 1), state);

        assert_eq!(pollers.connector_id, None);
        pollers.sync("c-1", &[node("n-1", "10.0.0.1")]);

        assert_eq!(pollers.connector_id.as_deref(), Some("c-1"));
    }

    #[test]
    fn sync_restarts_every_poller_when_the_connector_id_changes() {
        let (state, _rx) = state();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        let mut pollers = AdmissionPollers::new(4000, Ipv4Addr::new(10, 66, 66, 1), state);

        pollers.sync("c-1", &[node("n-1", "10.0.0.1")]);
        let first_id = pollers.tasks.get("n-1").unwrap().id();
        pollers.sync("c-2", &[node("n-1", "10.0.0.1")]);
        let second_id = pollers.tasks.get("n-1").unwrap().id();

        assert_ne!(
            first_id, second_id,
            "a new connector_id must restart the node's poller"
        );
        assert_eq!(pollers.connector_id.as_deref(), Some("c-2"));
    }

    #[test]
    fn sync_starts_no_poller_for_an_empty_connector_id() {
        let (state, _rx) = state();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        let mut pollers = AdmissionPollers::new(4000, Ipv4Addr::new(10, 66, 66, 1), state);

        pollers.sync("c-1", &[node("n-1", "10.0.0.1")]);
        pollers.sync("  ", &[node("n-1", "10.0.0.1")]);

        assert!(pollers.running_node_ids().is_empty());
        assert_eq!(pollers.connector_id, None);
    }

    /// Records the path of every request (and, alongside, its capabilities header), answering
    /// each poll with `type=none` so the poller simply polls again.
    async fn spawn_path_recording_gatekeeper() -> (
        u16,
        Arc<Mutex<Vec<String>>>,
        Arc<Mutex<Vec<Option<String>>>>,
    ) {
        let paths = Arc::new(Mutex::new(Vec::new()));
        let capabilities = Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (recorder, capability_recorder) = (paths.clone(), capabilities.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let (recorder, capability_recorder) =
                    (recorder.clone(), capability_recorder.clone());
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            hyper::service::service_fn(move |req: Request<Incoming>| {
                                // One lock order for both, so the two lists stay index-aligned.
                                let mut paths = recorder.lock().unwrap();
                                capability_recorder.lock().unwrap().push(
                                    req.headers()
                                        .get(CAPABILITIES_HEADER)
                                        .and_then(|value| value.to_str().ok())
                                        .map(str::to_string),
                                );
                                paths.push(req.uri().path().to_string());
                                drop(paths);
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .header("Content-Type", "application/json")
                                            .body(Full::new(Bytes::from_static(
                                                b"{\"type\":\"none\"}",
                                            )))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        (port, paths, capabilities)
    }

    async fn wait_for_poll_path(paths: &Arc<Mutex<Vec<String>>>, expected: &str) {
        for _ in 0..100 {
            if paths.lock().unwrap().iter().any(|path| path == expected) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let seen = paths.lock().unwrap();
        panic!(
            "no poll to {expected} within 2s; saw {} polls, last ones {:?}",
            seen.len(),
            seen.iter().rev().take(5).collect::<Vec<_>>()
        );
    }

    /// TT-2290: the poll really goes out under the heartbeat's connector_id, and after a change of
    /// id every later poll uses the new one.
    #[tokio::test]
    async fn pollers_poll_under_the_heartbeats_connector_id_and_follow_a_change() {
        let (state, _rx) = state();
        let (port, paths, _) = spawn_path_recording_gatekeeper().await;
        let mut pollers = AdmissionPollers::new(port, Ipv4Addr::new(127, 0, 0, 1), state);

        pollers.sync("c-1", &[node("n-1", "127.0.0.1")]);
        wait_for_poll_path(&paths, "/api/connector/c-1/poll").await;

        pollers.sync("c-2", &[node("n-1", "127.0.0.1")]);
        wait_for_poll_path(&paths, "/api/connector/c-2/poll").await;
        let seen_after_change = paths.lock().unwrap().len();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let later = paths.lock().unwrap()[seen_after_change..].to_vec();
        assert!(!later.is_empty(), "the poller should keep polling");
        assert!(
            later.iter().all(|path| path == "/api/connector/c-2/poll"),
            "every poll after the change must use the new id, saw {later:?}"
        );
    }

    /// Serves `admissions` flow-admission messages on `/poll` (then `type=none`, paced so the poller
    /// does not spin), and answers each `/admission-result` after `result_delay`, recording how many
    /// results were in progress at once and how many arrived in total.
    async fn spawn_admission_gatekeeper(
        admissions: usize,
        result_delay: Duration,
    ) -> (
        u16,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let served = Arc::new(AtomicUsize::new(0));
        let in_progress = Arc::new(AtomicUsize::new(0));
        let max_in_progress = Arc::new(AtomicUsize::new(0));
        let results = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (max_out, results_out) = (max_in_progress.clone(), results.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let (served, in_progress, max_in_progress, results) = (
                    served.clone(),
                    in_progress.clone(),
                    max_in_progress.clone(),
                    results.clone(),
                );
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            hyper::service::service_fn(move |req: Request<Incoming>| {
                                let (served, in_progress, max_in_progress, results) = (
                                    served.clone(),
                                    in_progress.clone(),
                                    max_in_progress.clone(),
                                    results.clone(),
                                );
                                async move {
                                    let body = if req.uri().path().ends_with("/poll") {
                                        let n = served.fetch_add(1, Ordering::SeqCst);
                                        if n < admissions {
                                            serde_json::json!({
                                                "type": "admission",
                                                "admission": {
                                                    "flow_id": format!("flow-{n}"),
                                                    "gateway_id": "gw-unknown",
                                                    "node_id": "n-1",
                                                    "port": 40000 + n,
                                                    "user_public_key": null,
                                                    "signature": null,
                                                    "signed_data": null
                                                }
                                            })
                                            .to_string()
                                        } else {
                                            tokio::time::sleep(Duration::from_millis(50)).await;
                                            "{\"type\":\"none\"}".to_string()
                                        }
                                    } else {
                                        let now = in_progress.fetch_add(1, Ordering::SeqCst) + 1;
                                        max_in_progress.fetch_max(now, Ordering::SeqCst);
                                        tokio::time::sleep(result_delay).await;
                                        in_progress.fetch_sub(1, Ordering::SeqCst);
                                        results.fetch_add(1, Ordering::SeqCst);
                                        "{}".to_string()
                                    };
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .header("Content-Type", "application/json")
                                            .body(Full::new(Bytes::from(body)))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        (port, max_out, results_out)
    }

    async fn wait_for_results(
        results: &std::sync::atomic::AtomicUsize,
        expected: usize,
        within: Duration,
    ) {
        let deadline = tokio::time::Instant::now() + within;
        while results.load(std::sync::atomic::Ordering::SeqCst) < expected {
            assert!(
                tokio::time::Instant::now() < deadline,
                "only {} of {expected} admission results arrived within {within:?}",
                results.load(std::sync::atomic::Ordering::SeqCst)
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// TT-2298: admissions for one node run at the same time instead of one after another. Each
    /// result takes 300ms to be accepted; one at a time, four would take at least 1.2s and never
    /// overlap.
    #[tokio::test]
    async fn a_nodes_admissions_do_not_wait_for_each_other() {
        let (state, _rx) = state();
        let (port, max_in_progress, results) =
            spawn_admission_gatekeeper(4, Duration::from_millis(300)).await;
        let mut pollers = AdmissionPollers::new(port, Ipv4Addr::new(127, 0, 0, 1), state);

        pollers.sync("c-1", &[node("n-1", "127.0.0.1")]);
        wait_for_results(&results, 4, Duration::from_millis(1000)).await;

        assert!(
            max_in_progress.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "admissions ran one at a time"
        );
    }

    /// TT-2298: a burst larger than the cap never has more than MAX_CONCURRENT_ADMISSIONS_PER_NODE
    /// results in progress at once, and every admission is still answered.
    #[tokio::test]
    async fn a_burst_of_admissions_stays_within_the_per_node_cap() {
        let (state, _rx) = state();
        let burst = MAX_CONCURRENT_ADMISSIONS_PER_NODE + 8;
        let (port, max_in_progress, results) =
            spawn_admission_gatekeeper(burst, Duration::from_millis(300)).await;
        let mut pollers = AdmissionPollers::new(port, Ipv4Addr::new(127, 0, 0, 1), state);

        pollers.sync("c-1", &[node("n-1", "127.0.0.1")]);
        wait_for_results(&results, burst, Duration::from_secs(5)).await;

        let max = max_in_progress.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            max <= MAX_CONCURRENT_ADMISSIONS_PER_NODE,
            "{max} results in progress at once"
        );
        assert!(max >= 2, "admissions ran one at a time");
    }

    #[test]
    fn sync_does_not_restart_an_already_running_poller_for_the_same_node() {
        let (state, _rx) = state();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        let mut pollers = AdmissionPollers::new(4000, Ipv4Addr::new(10, 66, 66, 1), state);

        pollers.sync("c-1", &[node("n-1", "10.0.0.1")]);
        let first_id = pollers.tasks.get("n-1").unwrap().id();
        pollers.sync("c-1", &[node("n-1", "10.0.0.1")]);
        let second_id = pollers.tasks.get("n-1").unwrap().id();

        assert_eq!(
            first_id, second_id,
            "resyncing the same node must not spawn a new task"
        );
    }

    /// Exercises `connect_registered` itself (not a hand-rolled stand-in) against a loopback
    /// listener - proves the local port it registers is really the connection's own (matches what
    /// the server observed as the peer's port), and - the actual point of the whole mechanism -
    /// that it's registered under `node_for_outbound_control_channel_source_port` (the lookup
    /// `main.rs`'s `run_tun_send_loop` uses for this Connector's own outbound packets), not the
    /// unrelated `node_for_control_channel_port` (keyed the opposite way, for the opposite,
    /// Gatekeeper-dials-in direction - see both doc comments). Can't dial the real
    /// the real `gatekeeper_wg0_address` in a test process (no route to it without a real TUN
    /// device), so this points `connect_registered` at a loopback address instead.
    #[tokio::test]
    async fn connect_registered_registers_the_connections_own_local_port_as_an_outbound_one() {
        let (state, _rx) = state();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = listener.local_addr().unwrap().port();
        let observed_peer_port = tokio::spawn(async move {
            let (stream, peer_addr) = listener.accept().await.unwrap();
            drop(stream);
            peer_addr.port()
        });

        let stream = connect_registered(
            "n-1",
            &state.flow_table,
            Ipv4Addr::new(127, 0, 0, 1),
            server_port,
        )
        .await
        .unwrap();
        let local_port = stream.local_addr().unwrap().port();

        assert_eq!(
            observed_peer_port.await.unwrap(),
            local_port,
            "the port connect_registered records must really be this connection's own local port"
        );
        assert_eq!(
            state
                .flow_table
                .lock()
                .unwrap()
                .node_for_outbound_control_channel_source_port(local_port),
            Some("n-1"),
            "must be registered as an OUTBOUND control-channel port (source-port keyed) - the \
             mechanism run_tun_send_loop actually looks up for this Connector's own outbound \
             packets, not node_for_control_channel_port (the opposite, Gatekeeper-dials-in \
             direction)"
        );
        assert!(
            state
                .flow_table
                .lock()
                .unwrap()
                .node_for_control_channel_port(local_port)
                .is_none(),
            "must NOT be registered under the unrelated inbound mapping"
        );
    }

    /// Regression test for the actual production bug this whole mechanism exists to prevent:
    /// registering a connection's local port only *after* `connect()` resolves is always too
    /// late, since nothing routes the SYN that `connect()` itself needs to send until the
    /// registration already happened. `connect_registered` fixes this by binding (which assigns
    /// the local port synchronously, no network I/O) and registering *before* ever calling
    /// `connect()` - this test proves that ordering holds by registering nothing else in between:
    /// if `connect_registered` ever regressed to registering after connecting instead, the
    /// `flow_table` lookup inside the accept handler below (running concurrently, so it only ever
    /// observes state as it stood at whatever point the connection is far enough along for the
    /// peer to have been accepted) could race ahead of it. Run many times to make a race with any
    /// real chance of manifesting.
    #[tokio::test]
    async fn connect_registered_has_already_registered_the_port_by_the_time_the_peer_can_accept_the_connection()
     {
        for _ in 0..50 {
            let (state, _rx) = state();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server_port = listener.local_addr().unwrap().port();
            let flow_table_for_server = state.flow_table.clone();
            let accept_task = tokio::spawn(async move {
                let (_stream, peer_addr) = listener.accept().await.unwrap();
                // If registration happens strictly before connect() (the contract this test
                // exists to enforce), this lookup - running the instant the peer is observably
                // connected - must already see it; no sleep, no retry.
                flow_table_for_server
                    .lock()
                    .unwrap()
                    .node_for_outbound_control_channel_source_port(peer_addr.port())
                    .map(str::to_string)
            });

            let _stream = connect_registered(
                "n-1",
                &state.flow_table,
                Ipv4Addr::new(127, 0, 0, 1),
                server_port,
            )
            .await
            .unwrap();

            assert_eq!(
                accept_task.await.unwrap().as_deref(),
                Some("n-1"),
                "the port must already be registered by the moment the peer sees the connection arrive"
            );
        }
    }

    /// Regression test for a real bug caught in review before this ever shipped: `send_once`
    /// originally raced the connection-driving future against `send_request` via `tokio::select!`,
    /// which *drops* - not pauses - whichever side loses. `send_request` resolves once response
    /// *headers* arrive, before its body is necessarily fully read; dropping the connection driver
    /// right then leaves `.collect()` awaiting bytes nothing is left to ever read off the socket
    /// again - a silent, permanent hang. A response fully buffered in one packet (the other test's
    /// small fixed body over loopback) doesn't reliably exercise this, since hyper may already have
    /// the whole thing read before `send_request`'s future is even polled to completion; this
    /// hand-rolled server writes headers, waits, then writes the body in a genuinely separate
    /// write, forcing a real second read to be necessary.
    #[tokio::test]
    async fn send_once_still_reads_a_response_body_that_arrives_in_a_separate_read_after_headers_do()
     {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let body = b"{\"type\":\"none\"}";
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(headers.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            stream.write_all(body).await.unwrap();
            let _ = stream.shutdown().await;
        });

        let stream = TcpStream::connect(("127.0.0.1", server_port))
            .await
            .unwrap();
        let request = Request::builder()
            .method("GET")
            .uri("/")
            .header("Host", format!("127.0.0.1:{server_port}"))
            .body(
                Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();

        let (status, body) = send_once(stream, request, Duration::from_secs(5))
            .await
            .expect(
                "must not hang or fail when the response body arrives in a separate read after headers",
            );

        assert!(status.is_success());
        assert_eq!(&body[..], b"{\"type\":\"none\"}");
    }

    /// TT-2144's own version of the TT-2145 regression this codebase already learned from once: a
    /// null signature triple must deserialize into `ConnectorPollResponse` and reach
    /// `handle_flow_admission` as a considered refusal, not fail JSON extraction outright - now at
    /// this module's own deserialization boundary instead of an axum-extracted request, since
    /// that's where the equivalent risk moved to once Gatekeeper stopped calling into the Connector
    /// directly.
    #[test]
    fn a_null_signature_triple_in_a_polled_admission_deserializes_as_a_considered_refusal_not_a_parse_failure()
     {
        let raw = serde_json::json!({
            "type": "admission",
            "admission": {
                "flow_id": "flow-1",
                "gateway_id": "gw-1",
                "node_id": "n-1",
                "port": 51820,
                "user_public_key": null,
                "signature": null,
                "signed_data": null
            }
        });
        let message: ConnectorPollResponse = serde_json::from_value(raw)
            .expect("a null signature triple must deserialize, not fail parsing");
        assert_eq!(message.kind, "admission");
        assert!(message.admission.is_some());
    }

    /// Spawns a loopback HTTP/1.1 server standing in for Gatekeeper, and returns the address/port
    /// pair to pass as `handle_admission`/`handle_message`'s `gatekeeper_addr`/
    /// `gatekeeper_http_port` - what makes this module's real network-calling code (not just
    /// `connect_registered`/`send_once` in isolation) exercisable in a test process at all, since
    /// the real `gatekeeper_wg0_address` has no route to it without an actual TUN device.
    /// `on_admission_result` receives the path and body of each posted-back admission or release
    /// result, for tests that need to assert on what was actually sent.
    async fn spawn_mock_gatekeeper(
        on_admission_result: impl Fn(&str, serde_json::Value) + Send + Sync + 'static,
    ) -> (Ipv4Addr, u16) {
        let on_admission_result = std::sync::Arc::new(on_admission_result);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let on_admission_result = on_admission_result.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            hyper::service::service_fn(move |req: Request<Incoming>| {
                                let on_admission_result = on_admission_result.clone();
                                async move {
                                    let path = req.uri().path().to_string();
                                    if path.ends_with("/admission-result")
                                        || path.ends_with("/release-result")
                                    {
                                        let body =
                                            req.into_body().collect().await.unwrap().to_bytes();
                                        let parsed: serde_json::Value =
                                            serde_json::from_slice(&body).unwrap();
                                        on_admission_result(&path, parsed);
                                    }
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(204)
                                            .body(
                                                Empty::<Bytes>::new()
                                                    .map_err(|never: std::convert::Infallible| {
                                                        match never {}
                                                    })
                                                    .boxed(),
                                            )
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        (Ipv4Addr::new(127, 0, 0, 1), port)
    }

    #[tokio::test]
    async fn an_admitted_flow_hands_a_reclaimed_pending_packet_back_over_the_recovered_channel_and_posts_the_result()
     {
        let (state, mut rx) = state();
        let posted = std::sync::Arc::new(Mutex::new(Vec::new()));
        let posted_writer = posted.clone();
        let (gatekeeper_addr, gatekeeper_port) =
            spawn_mock_gatekeeper(move |_, body| posted_writer.lock().unwrap().push(body)).await;
        // Warms the audit log's lazy first-write path (file creation, tokio's blocking-thread-pool
        // cold start) outside the timed window below - otherwise that one-time cost can occasionally
        // eat enough of PENDING_PACKET_TTL under a large parallel test run to make this flaky for reasons
        // that have nothing to do with the actual behavior under test.
        state
            .audit_log
            .record(crate::audit::AuditEvent::FlowReleased {
                flow_id: "warm-up".to_string(),
                gateway_id: "warm-up".to_string(),
            })
            .await
            .unwrap();
        let device = crate::crypto::generate_keypair();
        state
            .policy_store
            .apply(crate::dto::ConnectorHeartbeatResponse {
                connector_id: "c-1".to_string(),
                connector_public_key: None,
                connector_virtual_ip: Some("10.98.0.1".to_string()),
                generated_at: "2026-08-27T10:00:00Z".to_string(),
                expires_at: "2099-01-01T00:00:00Z".to_string(),
                nonce: "n1".to_string(),
                policy_bundles: vec![crate::dto::PolicyBundle {
                    gateway_id: "gw-1".to_string(),
                    location: "Amsterdam".to_string(),
                    hostname: "crm.internal.example.com".to_string(),
                    access_mode: "SELECTED_USERS".to_string(),
                    endpoints: vec![],
                    port_rules: None,
                    gateway_address: None,
                    address_rules: None,
                    entitlement_list: vec![crate::dto::Entitlement {
                        user_id: "u-1".to_string(),
                        device_public_key: Some(device.public_key_hex.clone()),
                    }],
                }],
                node_list: vec![],
                zero_trust_enabled: None,
                live_sessions: None,
                connection_event_results: None,
            })
            .unwrap();
        let signature = crate::crypto::sign_to_base64(&device.signing_key, b"session-nonce-1");
        use base64::Engine as _;
        let signed_data = base64::engine::general_purpose::STANDARD.encode("session-nonce-1");

        // The gap between buffering and this function's own internal reclaim check
        // (`take_pending_packet`) spans a real `.await` on `handle_flow_admission` - including a
        // genuine disk write via `decide_access_and_audit`'s audit entry - which a sufficiently
        // busy parallel test run (many other tests' own spawn_blocking work contending for the
        // same pool) can occasionally push past the production PENDING_PACKET_TTL, for reasons that have
        // nothing to do with whether the reclaim wiring itself is correct. Retried a few times
        // with a fresh buffer+flow_id each attempt rather than lengthened, since the TTL itself is
        // a fixed production value this test must exercise as-is, not something to relax.
        let mut recovered = None;
        for attempt in 0..5 {
            let flow_id = format!("flow-{attempt}");
            let request = FlowAdmissionRequest {
                flow_id: flow_id.clone(),
                gateway_id: "gw-1".to_string(),
                node_id: "n-1".to_string(),
                port: 51820,
                user_public_key: Some(device.public_key_hex.clone()),
                signature: Some(signature.clone()),
                signed_data: Some(signed_data.clone()),
                transport: None,
                gateway_address: None,
                destination_port: None,
                assigned_vpn_ip: None,
            };
            state.flow_table.lock().unwrap().buffer_pending_packet(
                "n-1",
                51820,
                vec![9, 8, 7],
                std::time::Instant::now(),
            );
            handle_admission(
                "n-1",
                gatekeeper_addr,
                gatekeeper_port,
                "c-1",
                &state,
                Some(request),
                None,
            )
            .await;
            if let Ok(result) = rx.try_recv() {
                recovered = Some(result);
                break;
            }
        }

        let (recovered_node_id, recovered_packet) = recovered.expect(
            "the buffered packet for this now-admitted (node_id, port) should have been handed back for forwarding, across every retry attempt",
        );
        assert_eq!(recovered_node_id, "n-1");
        assert_eq!(recovered_packet, vec![9, 8, 7]);
        assert_eq!(
            posted.lock().unwrap().last().unwrap()["decision"],
            "admit",
            "the admission decision must also have been posted back to Gatekeeper over the real network path"
        );
    }

    #[tokio::test]
    async fn a_refused_admissions_decision_never_reclaims_a_pending_packet_but_still_posts_the_refusal()
     {
        let (state, mut rx) = state();
        let posted = std::sync::Arc::new(Mutex::new(Vec::new()));
        let posted_writer = posted.clone();
        let (gatekeeper_addr, gatekeeper_port) =
            spawn_mock_gatekeeper(move |_, body| posted_writer.lock().unwrap().push(body)).await;
        state.flow_table.lock().unwrap().buffer_pending_packet(
            "n-1",
            51820,
            vec![9, 8, 7],
            std::time::Instant::now(),
        );
        let request = FlowAdmissionRequest {
            flow_id: "flow-1".to_string(),
            gateway_id: "gw-1".to_string(),
            node_id: "n-1".to_string(),
            port: 51820,
            user_public_key: None,
            signature: None,
            signed_data: None,
            transport: None,
            gateway_address: None,
            destination_port: None,
            assigned_vpn_ip: None,
        };

        handle_admission(
            "n-1",
            gatekeeper_addr,
            gatekeeper_port,
            "c-1",
            &state,
            Some(request),
            None,
        )
        .await;

        assert!(
            rx.try_recv().is_err(),
            "a refused flow's buffered packet must never be handed back for forwarding"
        );
        assert_eq!(posted.lock().unwrap().last().unwrap()["decision"], "refuse");
    }

    #[tokio::test]
    async fn a_release_message_removes_the_flow_and_records_an_audit_entry() {
        let (state, _rx) = state();
        state.flow_table.lock().unwrap().admit(
            "n-1".to_string(),
            51820,
            "gw-1".to_string(),
            "flow-1".to_string(),
            "dev-key".to_string(),
            vec![],
        );
        assert!(
            state
                .flow_table
                .lock()
                .unwrap()
                .gateway_for("n-1", 51820)
                .is_some()
        );

        let (gatekeeper_addr, gatekeeper_port) = spawn_mock_gatekeeper(|_, _| {}).await;
        release_and_confirm(&state, gatekeeper_addr, gatekeeper_port, "flow-1").await;

        assert!(
            state
                .flow_table
                .lock()
                .unwrap()
                .gateway_for("n-1", 51820)
                .is_none()
        );
    }

    /// Runs `handle_release` as the poller does and waits for its confirmation task to finish.
    async fn release_and_confirm(
        state: &ControlPlaneState,
        gatekeeper_addr: Ipv4Addr,
        gatekeeper_port: u16,
        flow_id: &str,
    ) {
        let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_ADMISSIONS_PER_NODE));
        let mut in_flight = JoinSet::new();
        handle_release(
            "n-1",
            gatekeeper_addr,
            gatekeeper_port,
            "c-1",
            state,
            Some(release(flow_id)),
            &slots,
            &ConfirmationsInFlight::default(),
            &mut in_flight,
        )
        .await;
        while let Some(joined) = in_flight.join_next().await {
            joined.unwrap();
        }
    }

    fn release(flow_id: &str) -> FlowReleaseRequest {
        FlowReleaseRequest {
            flow_id: flow_id.to_string(),
            gateway_id: "gw-1".to_string(),
            port: 51820,
        }
    }

    /// TT-3893 point 11: every poll tells Gatekeeper this Connector confirms releases - not just
    /// the first one, since Gatekeeper takes the capability from the latest poll.
    #[tokio::test]
    async fn every_poll_reports_the_release_confirm_capability() {
        let (state, _rx) = state();
        let (port, paths, capabilities) = spawn_path_recording_gatekeeper().await;
        let mut pollers = AdmissionPollers::new(port, Ipv4Addr::new(127, 0, 0, 1), state);

        pollers.sync("c-1", &[node("n-1", "127.0.0.1")]);
        for _ in 0..100 {
            if paths.lock().unwrap().len() >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let seen = capabilities.lock().unwrap().clone();
        assert!(
            seen.len() >= 3,
            "expected several polls, saw {}",
            seen.len()
        );
        assert!(
            seen.iter()
                .all(|value| value.as_deref() == Some("release-confirm")),
            "every poll must carry the capability header, saw {seen:?}"
        );
    }

    /// TT-3893 point 11: a release is confirmed exactly once, naming the flow, and only once the
    /// flow is already gone from the table.
    #[tokio::test]
    async fn a_release_is_confirmed_once_after_the_flow_is_gone() {
        let (state, _rx) = state();
        state.flow_table.lock().unwrap().admit(
            "n-1".to_string(),
            51820,
            "gw-1".to_string(),
            "flow-1".to_string(),
            "dev-key".to_string(),
            vec![],
        );
        let posted = Arc::new(Mutex::new(Vec::new()));
        let posted_writer = posted.clone();
        let flow_table = state.flow_table.clone();
        let (gatekeeper_addr, gatekeeper_port) = spawn_mock_gatekeeper(move |path, body| {
            let still_admitted = flow_table
                .lock()
                .unwrap()
                .gateway_for("n-1", 51820)
                .is_some();
            posted_writer
                .lock()
                .unwrap()
                .push((path.to_string(), body, still_admitted));
        })
        .await;

        release_and_confirm(&state, gatekeeper_addr, gatekeeper_port, "flow-1").await;

        let posted = posted.lock().unwrap();
        assert_eq!(posted.len(), 1, "exactly one confirmation, saw {posted:?}");
        let (path, body, still_admitted) = &posted[0];
        assert_eq!(path, "/api/connector/c-1/release-result");
        assert_eq!(body, &serde_json::json!({ "flow_id": "flow-1" }));
        assert!(
            !still_admitted,
            "the confirmation must go out only after the flow left the table"
        );
    }

    /// A release for a flow this Connector does not know (already gone) is still confirmed, so
    /// Gatekeeper stops re-sending it.
    #[tokio::test]
    async fn a_release_of_an_unknown_flow_is_still_confirmed() {
        let (state, _rx) = state();
        let posted = Arc::new(Mutex::new(Vec::new()));
        let posted_writer = posted.clone();
        let (gatekeeper_addr, gatekeeper_port) = spawn_mock_gatekeeper(move |path, body| {
            posted_writer.lock().unwrap().push((path.to_string(), body))
        })
        .await;

        release_and_confirm(&state, gatekeeper_addr, gatekeeper_port, "flow-unknown").await;

        assert_eq!(
            *posted.lock().unwrap(),
            vec![(
                "/api/connector/c-1/release-result".to_string(),
                serde_json::json!({ "flow_id": "flow-unknown" })
            )]
        );
    }

    /// A release received twice (Gatekeeper re-sends an unconfirmed one) is released and confirmed
    /// again without harm.
    #[tokio::test]
    async fn a_repeated_release_is_confirmed_again() {
        let (state, _rx) = state();
        let posted = Arc::new(Mutex::new(Vec::new()));
        let posted_writer = posted.clone();
        let (gatekeeper_addr, gatekeeper_port) =
            spawn_mock_gatekeeper(move |_, body| posted_writer.lock().unwrap().push(body)).await;

        for _ in 0..2 {
            release_and_confirm(&state, gatekeeper_addr, gatekeeper_port, "flow-1").await;
        }

        assert_eq!(posted.lock().unwrap().len(), 2);
        assert!(
            state
                .flow_table
                .lock()
                .unwrap()
                .was_recently_released("flow-1")
        );
    }

    /// A confirmation that cannot be delivered (nothing listening) is logged, not a panic, and the
    /// flow is still released.
    #[tokio::test]
    async fn a_release_whose_confirmation_cannot_be_delivered_still_releases_the_flow() {
        let (state, _rx) = state();
        state.flow_table.lock().unwrap().admit(
            "n-1".to_string(),
            51820,
            "gw-1".to_string(),
            "flow-1".to_string(),
            "dev-key".to_string(),
            vec![],
        );
        let closed_port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };

        release_and_confirm(&state, Ipv4Addr::new(127, 0, 0, 1), closed_port, "flow-1").await;

        assert!(
            state
                .flow_table
                .lock()
                .unwrap()
                .gateway_for("n-1", 51820)
                .is_none()
        );
    }

    /// Answers every request with `status` and an empty body.
    async fn spawn_gatekeeper_answering(status: u16) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            hyper::service::service_fn(move |req: Request<Incoming>| async move {
                                let _ = req.into_body().collect().await;
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(status)
                                        .body(
                                            Empty::<Bytes>::new()
                                                .map_err(|never: std::convert::Infallible| {
                                                    match never {}
                                                })
                                                .boxed(),
                                        )
                                        .unwrap(),
                                )
                            }),
                        )
                        .await;
                });
            }
        });
        port
    }

    /// TT-3893 review: a result post counts as delivered only on a success status, for every kind of
    /// result, not just the release confirmation.
    #[tokio::test]
    async fn a_result_post_is_delivered_only_on_a_success_status() {
        let (state, _rx) = state();
        let localhost = Ipv4Addr::new(127, 0, 0, 1);

        let ok = spawn_gatekeeper_answering(204).await;
        assert!(
            post_to_gatekeeper(
                "n-1",
                &state,
                localhost,
                ok,
                "/api/connector/c-1/admission-result",
                b"{}".to_vec()
            )
            .await
            .is_ok()
        );

        let refused = spawn_gatekeeper_answering(500).await;
        assert!(matches!(
            post_to_gatekeeper("n-1", &state, localhost, refused, "/api/connector/c-1/admission-result", b"{}".to_vec()).await,
            Err(PostFailure::Refused(status)) if status == StatusCode::INTERNAL_SERVER_ERROR
        ));

        let closed_port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        assert!(matches!(
            post_to_gatekeeper(
                "n-1",
                &state,
                localhost,
                closed_port,
                "/api/connector/c-1/admission-result",
                b"{}".to_vec()
            )
            .await,
            Err(PostFailure::Unreachable(_))
        ));
    }

    /// TT-3893 review: a Gatekeeper from before release confirmation answers the unknown path with 401
    /// (or 404/405): the node is noted once, not reported as a failed confirmation on every flow.
    #[tokio::test]
    async fn a_gatekeeper_without_release_confirmation_is_noted_once_per_node() {
        assert!(predates_release_confirmation(StatusCode::UNAUTHORIZED));
        assert!(predates_release_confirmation(StatusCode::NOT_FOUND));
        assert!(predates_release_confirmation(
            StatusCode::METHOD_NOT_ALLOWED
        ));
        assert!(!predates_release_confirmation(StatusCode::FORBIDDEN));
        assert!(!predates_release_confirmation(
            StatusCode::INTERNAL_SERVER_ERROR
        ));

        let (state, _rx) = state();
        let older = spawn_gatekeeper_answering(401).await;
        let localhost = Ipv4Addr::new(127, 0, 0, 1);
        confirm_release("n-older", localhost, older, "c-1", &state, "flow-1").await;
        assert!(
            NODES_WITHOUT_RELEASE_CONFIRMATION
                .lock()
                .unwrap()
                .contains("n-older")
        );

        let upgraded = spawn_gatekeeper_answering(204).await;
        confirm_release("n-older", localhost, upgraded, "c-1", &state, "flow-2").await;
        assert!(
            !NODES_WITHOUT_RELEASE_CONFIRMATION
                .lock()
                .unwrap()
                .contains("n-older")
        );
    }

    /// TT-3893 review: the poll loop never waits for a slot on a release, and a confirmation never queues
    /// for one. With every slot taken the release still happens at once, no confirmation is started,
    /// and the slot an admission waits for is not taken by a confirmation; the Gatekeeper's re-sent
    /// release is confirmed once a slot is free.
    #[tokio::test]
    async fn a_release_with_no_free_slot_is_released_at_once_and_confirmed_on_its_re_send() {
        let (state, _rx) = state();
        let posted = Arc::new(Mutex::new(Vec::new()));
        let posted_writer = posted.clone();
        let (gatekeeper_addr, gatekeeper_port) =
            spawn_mock_gatekeeper(move |_, body| posted_writer.lock().unwrap().push(body)).await;
        let slots = Arc::new(Semaphore::new(0));
        let confirming = ConfirmationsInFlight::default();
        let mut in_flight = JoinSet::new();

        tokio::time::timeout(
            Duration::from_secs(1),
            handle_release(
                "n-1",
                gatekeeper_addr,
                gatekeeper_port,
                "c-1",
                &state,
                Some(release("flow-1")),
                &slots,
                &confirming,
                &mut in_flight,
            ),
        )
        .await
        .expect("handle_release returned without waiting for a slot");
        assert!(
            state
                .flow_table
                .lock()
                .unwrap()
                .was_recently_released("flow-1")
        );
        assert!(in_flight.is_empty(), "no confirmation waits for a slot");

        // An admission waiting for the slot gets it the moment it is freed: no confirmation is queued.
        let admission = tokio::spawn({
            let slots = slots.clone();
            async move { slots.acquire_owned().await.unwrap() }
        });
        slots.add_permits(1);
        let admission_permit = tokio::time::timeout(Duration::from_secs(1), admission)
            .await
            .expect("the admission got the freed slot")
            .unwrap();
        drop(admission_permit);

        handle_release(
            "n-1",
            gatekeeper_addr,
            gatekeeper_port,
            "c-1",
            &state,
            Some(release("flow-1")),
            &slots,
            &confirming,
            &mut in_flight,
        )
        .await;
        while let Some(joined) = in_flight.join_next().await {
            joined.unwrap();
        }
        assert_eq!(posted.lock().unwrap().len(), 1);
    }

    /// TT-3893 review: a release the Gatekeeper re-sends while its confirmation is still in flight
    /// starts no second confirmation.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_re_sent_release_whose_confirmation_is_in_flight_posts_once() {
        let (state, _rx) = state();
        let posted = Arc::new(Mutex::new(Vec::new()));
        let posted_writer = posted.clone();
        let (gatekeeper_addr, gatekeeper_port) = spawn_mock_gatekeeper(move |_, body| {
            // A slow Gatekeeper: the first confirmation is still in flight while the copies arrive.
            std::thread::sleep(Duration::from_millis(300));
            posted_writer.lock().unwrap().push(body);
        })
        .await;
        let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_ADMISSIONS_PER_NODE));
        let confirming = ConfirmationsInFlight::default();
        let mut in_flight = JoinSet::new();

        for _ in 0..3 {
            handle_release(
                "n-1",
                gatekeeper_addr,
                gatekeeper_port,
                "c-1",
                &state,
                Some(release("flow-1")),
                &slots,
                &confirming,
                &mut in_flight,
            )
            .await;
        }
        while let Some(joined) = in_flight.join_next().await {
            joined.unwrap();
        }

        assert_eq!(posted.lock().unwrap().len(), 1);
        assert_eq!(
            slots.available_permits(),
            MAX_CONCURRENT_ADMISSIONS_PER_NODE
        );
        // Once it finished, a later copy is confirmed again.
        handle_release(
            "n-1",
            gatekeeper_addr,
            gatekeeper_port,
            "c-1",
            &state,
            Some(release("flow-1")),
            &slots,
            &confirming,
            &mut in_flight,
        )
        .await;
        while let Some(joined) = in_flight.join_next().await {
            joined.unwrap();
        }
        assert_eq!(posted.lock().unwrap().len(), 2);
    }

    /// TT-3893 review: a re-sent release is confirmed again but audited once.
    #[tokio::test]
    async fn a_re_sent_release_is_audited_once() {
        let (mut state, _rx) = state();
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("audit.log");
        state.audit_log = Arc::new(AuditLog::new(audit_path.clone()));
        let (gatekeeper_addr, gatekeeper_port) = spawn_mock_gatekeeper(|_, _| {}).await;

        for _ in 0..3 {
            release_and_confirm(&state, gatekeeper_addr, gatekeeper_port, "flow-1").await;
        }

        let released = std::fs::read_to_string(&audit_path)
            .unwrap()
            .lines()
            .filter(|line| line.contains("\"flow_released\""))
            .count();
        assert_eq!(released, 1);
    }

    /// A refused confirmation does not stop the poller: it keeps polling afterwards and does not
    /// retry the confirmation on its own (Gatekeeper re-sends the release instead).
    #[tokio::test]
    async fn a_refused_confirmation_does_not_stop_the_poller() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let polls = Arc::new(AtomicUsize::new(0));
        let confirmations = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (polls_seen, confirmations_seen) = (polls.clone(), confirmations.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let (polls, confirmations) = (polls_seen.clone(), confirmations_seen.clone());
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            hyper::service::service_fn(move |req: Request<Incoming>| {
                                let (polls, confirmations) = (polls.clone(), confirmations.clone());
                                async move {
                                    let (status, body) = if req.uri().path().ends_with("/poll") {
                                        let body = if polls.fetch_add(1, Ordering::SeqCst) == 0 {
                                            serde_json::json!({
                                                "type": "release",
                                                "release": {
                                                    "flow_id": "flow-1",
                                                    "gateway_id": "gw-1",
                                                    "port": 51820
                                                }
                                            })
                                            .to_string()
                                        } else {
                                            tokio::time::sleep(Duration::from_millis(20)).await;
                                            "{\"type\":\"none\"}".to_string()
                                        };
                                        (200, body)
                                    } else {
                                        confirmations.fetch_add(1, Ordering::SeqCst);
                                        (500, "{}".to_string())
                                    };
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(status)
                                            .header("Content-Type", "application/json")
                                            .body(Full::new(Bytes::from(body)))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        let (state, _rx) = state();
        let mut pollers = AdmissionPollers::new(port, Ipv4Addr::new(127, 0, 0, 1), state);

        pollers.sync("c-1", &[node("n-1", "127.0.0.1")]);
        for _ in 0..100 {
            if polls.load(Ordering::SeqCst) >= 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        assert!(
            polls.load(Ordering::SeqCst) >= 4,
            "the poller must keep polling after a refused confirmation"
        );
        assert_eq!(confirmations.load(Ordering::SeqCst), 1);
    }

    /// A Gatekeeper that never answers a confirmation does not hold up the next poll: the
    /// confirmation runs in its own task, so the poller keeps polling while it hangs.
    #[tokio::test]
    async fn a_hanging_confirmation_does_not_delay_the_next_poll() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let polls = Arc::new(AtomicUsize::new(0));
        let confirmations_started = Arc::new(AtomicUsize::new(0));
        let confirmations_answered = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let counters = (
            polls.clone(),
            confirmations_started.clone(),
            confirmations_answered.clone(),
        );
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let counters = counters.clone();
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            hyper::service::service_fn(move |req: Request<Incoming>| {
                                let (polls, started, answered) = counters.clone();
                                async move {
                                    let body = if req.uri().path().ends_with("/poll") {
                                        if polls.fetch_add(1, Ordering::SeqCst) == 0 {
                                            serde_json::json!({
                                                "type": "release",
                                                "release": {
                                                    "flow_id": "flow-1",
                                                    "gateway_id": "gw-1",
                                                    "port": 51820
                                                }
                                            })
                                            .to_string()
                                        } else {
                                            tokio::time::sleep(Duration::from_millis(20)).await;
                                            "{\"type\":\"none\"}".to_string()
                                        }
                                    } else {
                                        started.fetch_add(1, Ordering::SeqCst);
                                        tokio::time::sleep(Duration::from_secs(60)).await;
                                        answered.fetch_add(1, Ordering::SeqCst);
                                        "{}".to_string()
                                    };
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .header("Content-Type", "application/json")
                                            .body(Full::new(Bytes::from(body)))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        let (state, _rx) = state();
        let mut pollers = AdmissionPollers::new(port, Ipv4Addr::new(127, 0, 0, 1), state);

        pollers.sync("c-1", &[node("n-1", "127.0.0.1")]);
        for _ in 0..100 {
            if confirmations_started.load(Ordering::SeqCst) == 1
                && polls.load(Ordering::SeqCst) >= 4
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        assert_eq!(confirmations_started.load(Ordering::SeqCst), 1);
        assert_eq!(
            confirmations_answered.load(Ordering::SeqCst),
            0,
            "the confirmation must still be hanging"
        );
        assert!(
            polls.load(Ordering::SeqCst) >= 4,
            "the poller must keep polling while a confirmation hangs, saw {} polls",
            polls.load(Ordering::SeqCst)
        );
    }

    /// Serves `bodies` on `/poll`, one per poll, then `type=none` (paced so the poller does not
    /// spin). Returns the port, how many polls were served and the path of every other request.
    async fn spawn_scripted_gatekeeper(
        bodies: Vec<serde_json::Value>,
    ) -> (
        u16,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<Mutex<Vec<String>>>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let bodies = Arc::new(bodies);
        let polls = Arc::new(AtomicUsize::new(0));
        let others = Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (polls_out, others_out) = (polls.clone(), others.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let (bodies, polls, others) = (bodies.clone(), polls.clone(), others.clone());
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            hyper::service::service_fn(move |req: Request<Incoming>| {
                                let (bodies, polls, others) =
                                    (bodies.clone(), polls.clone(), others.clone());
                                async move {
                                    let body = if req.uri().path().ends_with("/poll") {
                                        let n = polls.fetch_add(1, Ordering::SeqCst);
                                        match bodies.get(n) {
                                            Some(body) => body.to_string(),
                                            None => {
                                                tokio::time::sleep(Duration::from_millis(50)).await;
                                                "{\"type\":\"none\"}".to_string()
                                            }
                                        }
                                    } else {
                                        others.lock().unwrap().push(req.uri().path().to_string());
                                        "{}".to_string()
                                    };
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .header("Content-Type", "application/json")
                                            .body(Full::new(Bytes::from(body)))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        (port, polls_out, others_out)
    }

    /// TT-4065 (spec §B.22 point 9): a `name_not_found` note, in the exact shape Gatekeeper sends
    /// it (TT-4170), becomes one report when its signature verifies, with the session of its
    /// `provision_token` and no gateway; one whose signature fails, and one missing its fields, are
    /// dropped without a report and do not stop the poller. Nothing is posted back, and the local
    /// audit log gets the report id without the name or the device key.
    #[tokio::test]
    async fn a_name_not_found_note_from_the_poll_becomes_one_report() {
        use base64::Engine as _;
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(
            crate::connection_events::ConnectionEvents::load(dir.path().join("events.json")).await,
        );
        let audit_path = dir.path().join("audit.log");
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let state = ControlPlaneState {
            policy_store: Arc::new(PolicyStore::new()),
            audit_log: Arc::new(AuditLog::new(audit_path.clone())),
            flow_table: Arc::new(Mutex::new(FlowTable::new())),
            recovered_packet_tx: tx,
            connection_events: Some(events.clone()),
            dns_cache: Arc::new(crate::dns_cache::DnsCache::new()),
        };
        let device = crate::crypto::generate_keypair();
        let signed = r#"{"device_id":"d-1","public_key":"k","protocol":"openvpn","provision_token":"_iwW9JAVm5D-Hv0tZ_1Wp9B2tk5o4pdDSmJ8M040V3Q"}"#;
        let note = |name: &str, signature: String| {
            serde_json::json!({
                "type": "name_not_found",
                "name_not_found": {
                    "name": name,
                    "domain": "acme.internal",
                    "user_public_key": device.public_key_hex,
                    "signature": signature,
                    "signed_data": base64::engine::general_purpose::STANDARD.encode(signed)
                }
            })
        };
        let good = crate::crypto::sign_to_base64(&device.signing_key, signed.as_bytes());
        let bad = crate::crypto::sign_to_base64(&device.signing_key, b"something else");
        let (port, polls, others) = spawn_scripted_gatekeeper(vec![
            note("forged.acme.internal", bad),
            serde_json::json!({"type": "name_not_found", "name_not_found": {"name": "x.acme.internal"}}),
            note("crm.acme.internal", good),
        ])
        .await;
        let mut pollers = AdmissionPollers::new(port, Ipv4Addr::new(127, 0, 0, 1), state);
        pollers.sync("c-1", &[node("n-1", "127.0.0.1")]);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let logged = std::fs::read_to_string(&audit_path).unwrap_or_default();
            if polls.load(Ordering::SeqCst) > 3 && logged.contains("name_not_found_reported") {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the note was not reported within 5s"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let queued = events.batch(chrono::Utc::now().timestamp_millis()).events;
        assert_eq!(queued.len(), 1, "only the note whose signature verifies");
        let report = &queued[0];
        assert_eq!(
            (
                report.kind,
                report.gateway_id.as_deref(),
                report.name.as_deref(),
                report.domain.as_deref(),
                report.device_public_key.as_str(),
                report.count
            ),
            (
                crate::connection_events::Kind::NameNotFound,
                None,
                Some("crm.acme.internal"),
                Some("acme.internal"),
                device.public_key_hex.as_str(),
                Some(1)
            )
        );
        assert_eq!(
            report.session_digest,
            crate::live_sessions::session_digest(signed.as_bytes()),
            "the session of the provision_token in the signed data"
        );
        assert!(report.session_digest.is_some());
        assert!(
            others.lock().unwrap().is_empty(),
            "a note posts nothing back"
        );
        let logged = std::fs::read_to_string(&audit_path).unwrap();
        let entries: Vec<serde_json::Value> = logged
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|entry: &serde_json::Value| entry["event"] == "name_not_found_reported")
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["report_id"], report.report_id);
        assert!(
            !logged.contains("crm.acme.internal"),
            "no name in the audit log"
        );
        assert!(
            !logged.contains("acme.internal"),
            "no domain in the audit log"
        );
        assert!(
            !logged.contains(&device.public_key_hex),
            "no device key in the audit log"
        );
    }

    #[tokio::test]
    async fn a_none_message_does_nothing() {
        let (state, _rx) = state();

        handle_message(
            "n-1",
            Ipv4Addr::new(127, 0, 0, 1),
            4000,
            "c-1",
            &state,
            ConnectorPollResponse {
                kind: "none".to_string(),
                admission: None,
                release: None,
                dns_admission: None,
                name_not_found: None,
            },
            None,
        )
        .await;
        // No assertion beyond "this returns without touching anything or attempting a network
        // call" - covered by the absence of any listener needing to be hit at all.
    }
}
