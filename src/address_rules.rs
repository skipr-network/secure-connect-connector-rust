//! TT-4265: the address rules of an Internal addresses gateway (epic TT-4184, Iteration 1).
//!
//! An Internal addresses gateway has no hostname, no gateway address and no port rules: users dial
//! the internal address itself (`ssh 10.6.20.30`), the node routes the gateway's prefixes to this
//! Connector (TT-4267), and this Connector admits a flow only when the device is entitled to the
//! gateway AND one rule allows the dialled address, transport and port. Nothing a rule doesn't name
//! is reachable.
//!
//! On the wire (signed policy bundle, relayed by the Agent unchanged):
//!
//! ```json
//! "address_rules": [
//!   { "addresses": ["10.6.20.1-10.6.20.254", "10.20.6.1"],
//!     "transport": "TCP" | "UDP" | "TCP_UDP",
//!     "ports": ["22", "8000-8080"] }
//! ]
//! ```
//!
//! Addresses are single IPv4 addresses or inclusive ranges; ports are single ports or inclusive
//! ranges. The Portal sends a subnet as the range it opens - its network and broadcast addresses left
//! out (TT-4261) - so this Connector matches exactly what it is sent and owns no product rule. A CIDR
//! entry is not accepted: it would open the network and broadcast addresses the Portal leaves out.
//!
//! Matching never expands a range: each rule keeps its addresses and ports as sorted, merged
//! inclusive intervals and a lookup is a binary search in each.
//!
//! Parsing is lenient in the narrowing direction only, as port rules are (TT-2514): an entry that
//! doesn't parse is dropped, and a rule left with no address, no port or a transport this Connector
//! doesn't know is dropped - it would match nothing anyway. One warning per rule says what was
//! dropped, never one per entry. A bad rule never fails the heartbeat, which would stop every gateway
//! on this Connector.
//!
//! An entry that touches an address no internal service can have is dropped too, whatever the Portal
//! allowed: this network (0.0.0.0/8), loopback (127.0.0.0/8), link-local and the cloud metadata
//! service (169.254.0.0/16), multicast and reserved (224.0.0.0 to 255.255.255.255).

use std::net::Ipv4Addr;

use serde::Serialize;

use crate::dto::RuleTransport;
use crate::flow_table::Transport;

/// One address rule, parsed: which transports it opens, and its addresses and ports as sorted,
/// non-overlapping, non-adjacent inclusive intervals. `span` is the lowest and highest address, so a
/// lookup skips a rule that cannot hold the address with one comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRule {
    transport: RuleTransport,
    addresses: Vec<(u32, u32)>,
    ports: Vec<(u16, u16)>,
    span: (u32, u32),
}

/// Addresses no internal service can have (see the module doc), as inclusive ranges.
const SPECIAL_ADDRESSES: [(u32, u32); 4] = [
    (0x0000_0000, 0x00FF_FFFF), // 0.0.0.0/8
    (0x7F00_0000, 0x7FFF_FFFF), // 127.0.0.0/8
    (0xA9FE_0000, 0xA9FE_FFFF), // 169.254.0.0/16
    (0xE000_0000, 0xFFFF_FFFF), // 224.0.0.0/4 and 240.0.0.0/4, broadcast included
];

fn touches_special((start, end): (u32, u32)) -> bool {
    SPECIAL_ADDRESSES
        .iter()
        .any(|&(low, high)| start <= high && low <= end)
}

/// A gateway's address rules. `allows` is the whole decision of TT-4265 beyond the entitlement.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressRules {
    rules: Vec<AddressRule>,
}

impl AddressRules {
    /// Whether one rule opens `transport` to `address` on `port`.
    pub fn allows(&self, transport: Transport, address: Ipv4Addr, port: u16) -> bool {
        let address = u32::from(address);
        self.rules.iter().any(|rule| {
            rule.span.0 <= address
                && address <= rule.span.1
                && opens(&rule.transport, transport)
                && contains(&rule.addresses, address)
                && contains(&rule.ports, port)
        })
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Parses the wire value leniently (see the module doc).
    pub fn from_wire(values: Vec<serde_json::Value>) -> Self {
        let rules = values
            .iter()
            .filter_map(|value| match AddressRule::from_wire(value) {
                Ok(rule) => Some(rule),
                Err(problem) => {
                    // The rule's shape and at most 128 characters of it: never a whole document.
                    let excerpt: String = value.to_string().chars().take(128).collect();
                    tracing::warn!(rule = %excerpt, problem, "Skipped an address rule");
                    None
                }
            })
            .collect();
        Self { rules }
    }
}

fn opens(rule: &RuleTransport, transport: Transport) -> bool {
    matches!(
        (rule, transport),
        (RuleTransport::TcpUdp, _)
            | (RuleTransport::Tcp, Transport::Tcp)
            | (RuleTransport::Udp, Transport::Udp)
    )
}

/// Whether `value` is in one of the sorted, non-overlapping `intervals`.
fn contains<T: Ord + Copy>(intervals: &[(T, T)], value: T) -> bool {
    // The first interval whose end is >= value; it holds value iff its start is <= value.
    let index = intervals.partition_point(|&(_, end)| end < value);
    intervals
        .get(index)
        .is_some_and(|&(start, _)| start <= value)
}

/// Sorts and merges inclusive intervals, so a lookup can binary-search them.
fn merged<T: Ord + Copy>(mut intervals: Vec<(T, T)>, next: impl Fn(T) -> Option<T>) -> Vec<(T, T)> {
    intervals.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = out.last_mut() {
            // Overlapping or adjacent (the last end's successor is this start): one interval.
            if start <= last.1 || next(last.1) == Some(start) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        out.push((start, end));
    }
    out
}

impl AddressRule {
    fn from_wire(value: &serde_json::Value) -> Result<Self, &'static str> {
        let object = value.as_object().ok_or("not an object")?;
        let transport = match object.get("transport") {
            Some(serde_json::Value::String(value)) => match value.as_str() {
                "TCP" => RuleTransport::Tcp,
                "UDP" => RuleTransport::Udp,
                "TCP_UDP" => RuleTransport::TcpUdp,
                _ => return Err("its transport is not TCP, UDP or TCP_UDP"),
            },
            _ => return Err("it has no transport"),
        };
        let mut dropped_addresses = 0usize;
        let mut special_addresses = 0usize;
        let mut first_dropped: Option<String> = None;
        let addresses: Vec<(u32, u32)> = entries(object.get("addresses"))
            .filter_map(|entry| {
                match entry.as_str().and_then(parse_address_entry) {
                    Some(range) if !touches_special(range) => return Some(range),
                    Some(_) => special_addresses += 1,
                    None => dropped_addresses += 1,
                }
                first_dropped.get_or_insert_with(|| excerpt(entry));
                None
            })
            .collect();
        let mut dropped_ports = 0usize;
        let ports: Vec<(u16, u16)> = entries(object.get("ports"))
            .filter_map(|entry| {
                let parsed = parse_port_entry(entry);
                if parsed.is_none() {
                    dropped_ports += 1;
                    first_dropped.get_or_insert_with(|| excerpt(entry));
                }
                parsed
            })
            .collect();
        if dropped_addresses + special_addresses + dropped_ports > 0 {
            tracing::warn!(
                dropped_addresses,
                special_addresses,
                dropped_ports,
                first = first_dropped.as_deref().unwrap_or(""),
                "Dropped entries of an address rule that don't parse or touch a special address"
            );
        }
        if addresses.is_empty() {
            return Err("it has no address that parses");
        }
        if ports.is_empty() {
            return Err("it has no port that parses");
        }
        let addresses = merged(addresses, |a: u32| a.checked_add(1));
        let span = (addresses[0].0, addresses[addresses.len() - 1].1);
        Ok(Self {
            transport,
            addresses,
            ports: merged(ports, |p: u16| p.checked_add(1)),
            span,
        })
    }
}

fn entries(value: Option<&serde_json::Value>) -> impl Iterator<Item = &serde_json::Value> {
    value
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
}

fn excerpt(value: &serde_json::Value) -> String {
    value.to_string().chars().take(64).collect()
}

/// `10.6.20.30` or `10.6.20.1-10.6.20.254` (inclusive, start not after end). Surrounding spaces are
/// allowed; a CIDR, an IPv6 address or a name is not.
fn parse_address_entry(entry: &str) -> Option<(u32, u32)> {
    let (start, end) = match entry.split_once('-') {
        Some((start, end)) => (start.trim(), end.trim()),
        None => (entry.trim(), entry.trim()),
    };
    let start = u32::from(start.parse::<Ipv4Addr>().ok()?);
    let end = u32::from(end.parse::<Ipv4Addr>().ok()?);
    (start <= end).then_some((start, end))
}

/// `22`, `"22"` or `"8000-8080"` (inclusive, 1 to 65535, start not after end).
fn parse_port_entry(entry: &serde_json::Value) -> Option<(u16, u16)> {
    let (start, end) = match entry {
        serde_json::Value::Number(number) => {
            let port = u16::try_from(number.as_u64()?).ok()?;
            (port, port)
        }
        serde_json::Value::String(text) => match text.split_once('-') {
            Some((start, end)) => (start.trim().parse().ok()?, end.trim().parse().ok()?),
            None => {
                let port = text.trim().parse().ok()?;
                (port, port)
            }
        },
        _ => return None,
    };
    (start >= 1 && start <= end).then_some((start, end))
}

impl AddressRules {
    /// The rules in the merged form this Connector enforces, one line per rule: `TCP
    /// 10.0.0.1-10.0.0.9,10.0.0.20 22,8000-8080`.
    fn enforced_lines(&self) -> Vec<String> {
        let range = |start: u32, end: u32| {
            if start == end {
                Ipv4Addr::from(start).to_string()
            } else {
                format!("{}-{}", Ipv4Addr::from(start), Ipv4Addr::from(end))
            }
        };
        self.rules
            .iter()
            .map(|rule| {
                let addresses: Vec<String> =
                    rule.addresses.iter().map(|&(s, e)| range(s, e)).collect();
                let ports: Vec<String> = rule
                    .ports
                    .iter()
                    .map(|&(s, e)| {
                        if s == e {
                            s.to_string()
                        } else {
                            format!("{s}-{e}")
                        }
                    })
                    .collect();
                format!(
                    "{} {} {}",
                    rule.transport.as_wire(),
                    addresses.join(","),
                    ports.join(",")
                )
            })
            .collect()
    }
}

/// How the local audit log records a gateway's address rules when its bundle is applied (spec
/// §B.10): how many rules are enforced and the SHA-256 of their enforced form, one line per rule -
/// like the entitlement list, never the rules themselves, which at the limits (1,000 rules) would make
/// one audit line megabytes long.
impl Serialize for AddressRules {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let text = self.enforced_lines().join("\n");
        let digest = hex::encode(ring::digest::digest(&ring::digest::SHA256, text.as_bytes()));
        let mut summary = serializer.serialize_struct("AddressRules", 2)?;
        summary.serialize_field("rule_count", &self.rules.len())?;
        summary.serialize_field("sha256", &digest)?;
        summary.end()
    }
}

/// `AddressRules` as shared by a bundle, for the audit entry (serde's `rc` feature is not on).
pub fn serialize_shared<S: serde::Serializer>(
    rules: &Option<std::sync::Arc<AddressRules>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match rules {
        Some(rules) => rules.as_ref().serialize(serializer),
        None => serializer.serialize_none(),
    }
}

/// Reads `address_rules` leniently (see the module doc): absent or `null` is `None` - a one-service
/// gateway, or an Agent or Portal that predates address rules; a list, even empty, makes the gateway
/// an Internal addresses gateway; any other shape is read as an empty list - an Internal addresses
/// gateway that allows nothing (fail closed), never a one-service gateway.
pub fn deserialize_address_rules<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<std::sync::Arc<AddressRules>>, D::Error> {
    use serde::Deserialize;
    let raw: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    Ok(match raw {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Array(values)) => {
            Some(std::sync::Arc::new(AddressRules::from_wire(values)))
        }
        Some(other) => {
            tracing::warn!(
                value = %excerpt(&other),
                "address_rules is not a list - the gateway allows nothing"
            );
            Some(std::sync::Arc::new(AddressRules::default()))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rules(value: serde_json::Value) -> AddressRules {
        AddressRules::from_wire(value.as_array().unwrap().clone())
    }

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    /// TT-4261 AC "Allowed by a rule", "Other port refused", "Address in no rule refused". The
    /// Portal sends 10.6.20.0/24 as the range it opens.
    #[test]
    fn a_subnet_rule_allows_its_addresses_on_its_port_only() {
        let rules = rules(json!([
            {"addresses": ["10.6.20.1-10.6.20.254"], "transport": "TCP", "ports": ["22"]}
        ]));

        assert!(rules.allows(Transport::Tcp, ip("10.6.20.30"), 22));
        assert!(!rules.allows(Transport::Tcp, ip("10.6.20.30"), 3389));
        assert!(!rules.allows(Transport::Tcp, ip("10.6.21.5"), 22));
        assert!(!rules.allows(Transport::Udp, ip("10.6.20.30"), 22));
    }

    /// AC "Network and broadcast left out": they are not in what the Portal sends, so they are refused;
    /// the first host address is allowed.
    #[test]
    fn network_and_broadcast_left_out_by_the_portal_are_refused() {
        let rules = rules(json!([
            {"addresses": ["10.20.5.1-10.20.5.254"], "transport": "TCP", "ports": ["443"]}
        ]));

        assert!(!rules.allows(Transport::Tcp, ip("10.20.5.0"), 443));
        assert!(!rules.allows(Transport::Tcp, ip("10.20.5.255"), 443));
        assert!(rules.allows(Transport::Tcp, ip("10.20.5.1"), 443));
    }

    /// AC "Range and list", "Address on its own".
    #[test]
    fn ranges_lists_and_single_addresses_match_without_expansion() {
        let rules = rules(json!([
            {"addresses": ["10.20.5.10-10.20.5.20"], "transport": "TCP", "ports": ["80", "443", "8000-8080"]},
            {"addresses": ["10.20.6.1"], "transport": "TCP", "ports": [443]}
        ]));

        assert!(rules.allows(Transport::Tcp, ip("10.20.5.15"), 8050));
        assert!(rules.allows(Transport::Tcp, ip("10.20.5.10"), 80));
        assert!(rules.allows(Transport::Tcp, ip("10.20.5.20"), 8080));
        assert!(!rules.allows(Transport::Tcp, ip("10.20.5.21"), 8080));
        assert!(!rules.allows(Transport::Tcp, ip("10.20.5.15"), 8081));
        assert!(!rules.allows(Transport::Tcp, ip("10.20.5.15"), 7999));
        assert!(rules.allows(Transport::Tcp, ip("10.20.6.1"), 443));
        assert!(!rules.allows(Transport::Tcp, ip("10.20.6.1"), 80));
    }

    /// AC "UDP": a UDP rule allows UDP only; TCP_UDP allows both.
    #[test]
    fn transports_are_matched_as_the_rule_names_them() {
        let rules = rules(json!([
            {"addresses": ["10.20.5.40"], "transport": "UDP", "ports": ["161"]},
            {"addresses": ["10.20.5.41"], "transport": "TCP_UDP", "ports": ["53"]}
        ]));

        assert!(rules.allows(Transport::Udp, ip("10.20.5.40"), 161));
        assert!(!rules.allows(Transport::Tcp, ip("10.20.5.40"), 161));
        assert!(rules.allows(Transport::Udp, ip("10.20.5.41"), 53));
        assert!(rules.allows(Transport::Tcp, ip("10.20.5.41"), 53));
    }

    /// A rule's address, port and transport must all hold in the same rule - an address of one rule
    /// with the port of another is refused.
    #[test]
    fn address_and_port_must_come_from_the_same_rule() {
        let rules = rules(json!([
            {"addresses": ["10.0.0.1"], "transport": "TCP", "ports": ["22"]},
            {"addresses": ["10.0.0.2"], "transport": "TCP", "ports": ["443"]}
        ]));

        assert!(!rules.allows(Transport::Tcp, ip("10.0.0.1"), 443));
        assert!(!rules.allows(Transport::Tcp, ip("10.0.0.2"), 22));
    }

    #[test]
    fn no_rules_allow_nothing() {
        let rules = AddressRules::default();

        assert!(!rules.allows(Transport::Tcp, ip("10.0.0.1"), 22));
    }

    /// Lenient in the narrowing direction only: a bad entry is dropped, the rest of the rule stays; a
    /// rule left with nothing to match, or of an unknown transport, is dropped; never a failure.
    #[test]
    fn entries_and_rules_that_do_not_parse_are_dropped_and_never_widen_a_rule() {
        let rules = rules(json!([
            {"addresses": ["10.0.0.1", "10.0.0.0/24", "fd00::1", "host.internal", "10.0.0.9-10.0.0.3", 42],
             "transport": "TCP", "ports": ["22", "0", "70000", "90-80", "x", null, 8443]},
            {"addresses": ["10.0.1.1"], "transport": "ICMP", "ports": ["22"]},
            {"addresses": ["10.0.2.1"], "transport": "TCP", "ports": []},
            {"addresses": [], "transport": "TCP", "ports": ["22"]},
            {"addresses": ["10.0.3.1"], "ports": ["22"]},
            null,
            "10.0.4.1"
        ]));

        assert_eq!(rules.len(), 1);
        assert!(rules.allows(Transport::Tcp, ip("10.0.0.1"), 22));
        assert!(rules.allows(Transport::Tcp, ip("10.0.0.1"), 8443));
        // The /24 was refused, so nothing else of 10.0.0.0/24 is open.
        assert!(!rules.allows(Transport::Tcp, ip("10.0.0.2"), 22));
        assert!(!rules.allows(Transport::Tcp, ip("10.0.0.0"), 22));
        assert!(!rules.allows(Transport::Tcp, ip("10.0.1.1"), 22));
        assert!(!rules.allows(Transport::Tcp, ip("10.0.2.1"), 22));
        assert!(!rules.allows(Transport::Tcp, ip("10.0.3.1"), 22));
    }

    #[test]
    fn overlapping_and_adjacent_entries_are_merged() {
        let rule = AddressRule::from_wire(&json!({
            "addresses": ["10.0.0.5-10.0.0.9", "10.0.0.1-10.0.0.4", "10.0.0.7", "10.0.0.20"],
            "transport": "TCP",
            "ports": ["100-200", "150-300", "301", "1000"]
        }))
        .unwrap();

        assert_eq!(
            rule.addresses,
            vec![
                (u32::from(ip("10.0.0.1")), u32::from(ip("10.0.0.9"))),
                (u32::from(ip("10.0.0.20")), u32::from(ip("10.0.0.20")))
            ]
        );
        assert_eq!(rule.ports, vec![(100, 301), (1000, 1000)]);
    }

    #[test]
    fn the_edges_of_the_usable_address_and_port_space_match() {
        let rules = rules(json!([
            {"addresses": ["1.0.0.0", "223.255.255.255"], "transport": "TCP", "ports": ["1", "65535"]}
        ]));

        assert!(rules.allows(Transport::Tcp, ip("1.0.0.0"), 1));
        assert!(rules.allows(Transport::Tcp, ip("223.255.255.255"), 65535));
        assert!(!rules.allows(Transport::Tcp, ip("1.0.0.1"), 1));
    }

    /// Review finding: loopback, link-local and the cloud metadata service, multicast, broadcast and
    /// 0.0.0.0/8 are never opened, whatever the Portal sent - an entry touching them is dropped, never
    /// clipped into something wider.
    #[test]
    fn entries_touching_special_addresses_are_dropped() {
        let rules = rules(json!([
            {"addresses": ["127.0.0.1", "169.254.169.254", "0.0.0.0", "255.255.255.255", "224.0.0.1",
                           "10.0.0.250-10.0.0.255", "126.255.255.250-127.0.0.5"],
             "transport": "TCP_UDP", "ports": ["22", "80"]}
        ]));

        assert_eq!(rules.len(), 1);
        for special in [
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "127.0.0.5",
        ] {
            assert!(!rules.allows(Transport::Tcp, ip(special), 80), "{special}");
        }
        assert!(rules.allows(Transport::Tcp, ip("10.0.0.255"), 80));
        // The range that crosses into loopback is dropped whole, not clipped.
        assert!(!rules.allows(Transport::Tcp, ip("126.255.255.250"), 80));
    }

    #[test]
    fn absent_or_null_is_no_address_rules_and_any_other_shape_allows_nothing() {
        #[derive(serde::Deserialize)]
        struct Holder {
            #[serde(default, deserialize_with = "deserialize_address_rules")]
            address_rules: Option<std::sync::Arc<AddressRules>>,
        }
        let read = |json: &str| serde_json::from_str::<Holder>(json).unwrap().address_rules;

        assert_eq!(read("{}"), None);
        assert_eq!(read(r#"{"address_rules": null}"#), None);
        assert_eq!(read(r#"{"address_rules": []}"#).unwrap().len(), 0);
        for odd in [
            r#"{"address_rules": {}}"#,
            r#"{"address_rules": "10.0.0.1"}"#,
        ] {
            let rules = read(odd).unwrap();
            assert!(rules.is_empty(), "{odd}");
        }
    }

    /// The audit entry carries the count and a digest of the enforced form, never the rules: the
    /// same rules written differently give the same digest, a different rule another.
    #[test]
    fn the_audit_form_is_a_count_and_a_digest_of_the_enforced_rules() {
        let one = rules(json!([
            {"addresses": ["10.0.0.2", "10.0.0.1", "10.0.1.1-10.0.1.9"], "transport": "TCP_UDP", "ports": ["22", 443, "8000-8080"]}
        ]));
        let same = rules(json!([
            {"addresses": ["10.0.0.1-10.0.0.2", "10.0.1.1-10.0.1.9"], "transport": "TCP_UDP", "ports": ["8000-8080", "443", "22"]}
        ]));
        let other = rules(json!([
            {"addresses": ["10.0.0.1-10.0.0.2"], "transport": "TCP_UDP", "ports": ["22"]}
        ]));

        assert_eq!(
            one.enforced_lines(),
            vec!["TCP_UDP 10.0.0.1-10.0.0.2,10.0.1.1-10.0.1.9 22,443,8000-8080".to_string()]
        );
        let audit = serde_json::to_value(&one).unwrap();
        assert_eq!(audit["rule_count"], 1);
        assert_eq!(audit["sha256"].as_str().unwrap().len(), 64);
        assert_eq!(audit, serde_json::to_value(&same).unwrap());
        assert_ne!(
            audit["sha256"],
            serde_json::to_value(&other).unwrap()["sha256"]
        );
    }

    /// TT-4295 (TT-4265 AC "Large rule"): a gateway of 1,000 rules, each of 256 addresses in ranges
    /// and lists and 1,024 ports, is parsed and decided without expanding anything. The worst case is
    /// measured on purpose: an address inside every rule's span but in no rule, so every rule is
    /// checked. The bounds are placeholders until TT-4271 sets the target, loose enough for a debug
    /// build on a shared CI runner and still far below the node's 10 s admission timeout; the timings
    /// are printed (`cargo test --release -- --nocapture a_thousand`) for TT-4271.
    #[test]
    fn a_thousand_large_rules_parse_and_decide_quickly() {
        let mut wire = Vec::new();
        for rule in 0..1000u32 {
            // 254 addresses as one range plus 2 single addresses = 256 per rule, in a /24 per rule;
            // the single addresses make every rule's span reach from 10.x to 172.17.x.
            let a = 10 + rule / 250;
            let b = rule % 250;
            // 1,024 ports: 1,000 in one range and 24 single ports.
            let mut ports = vec![json!(format!("{}-{}", 10_000 + rule, 10_999 + rule))];
            ports.extend((0..24).map(|i| json!((100 + i * 2).to_string())));
            wire.push(json!({
                "addresses": [format!("10.{a}.{b}.1-10.{a}.{b}.254"), format!("172.16.{a}.{b}"), format!("172.17.{a}.{b}")],
                "transport": if rule % 2 == 0 { "TCP" } else { "TCP_UDP" },
                "ports": ports
            }));
        }

        let started = std::time::Instant::now();
        let rules = AddressRules::from_wire(wire);
        let parsed_in = started.elapsed();
        assert_eq!(rules.len(), 1000);

        let started = std::time::Instant::now();
        for i in 0..2_000u32 {
            let rule = i % 1000;
            let (a, b) = (10 + rule / 250, rule % 250);
            assert!(rules.allows(
                Transport::Tcp,
                Ipv4Addr::new(10, a as u8, b as u8, 30),
                10_500 + rule as u16,
            ));
        }
        let hit = started.elapsed() / 2_000;
        let started = std::time::Instant::now();
        for _ in 0..2_000 {
            // Inside every rule's span, in no rule: the worst case.
            assert!(!rules.allows(Transport::Tcp, ip("100.0.0.1"), 22));
        }
        let worst = started.elapsed() / 2_000;
        eprintln!(
            "1,000 large rules: parsed in {parsed_in:?}; per decision {hit:?} (hit), {worst:?} (worst-case miss)"
        );

        let (parse_bound, decision_bound) = if cfg!(debug_assertions) {
            (
                std::time::Duration::from_secs(10),
                std::time::Duration::from_millis(2),
            )
        } else {
            (
                std::time::Duration::from_secs(2),
                std::time::Duration::from_micros(200),
            )
        };
        assert!(parsed_in < parse_bound, "parsed in {parsed_in:?}");
        assert!(worst < decision_bound, "worst-case decision {worst:?}");
        assert!(hit < decision_bound, "decision {hit:?}");
    }
}
