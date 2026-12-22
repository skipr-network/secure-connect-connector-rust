- Internal addresses gateways (epic TT-4184, Iteration 1): a policy bundle may carry `address_rules`, a list of
  rules of addresses (single IPv4 addresses or inclusive ranges), a transport (`TCP`, `UDP`, `TCP_UDP`) and ports
  (single ports or inclusive ranges). A gateway whose bundle carries the field, even empty, is decided by those
  rules alone: a flow is admitted only when the device is entitled to the gateway and one rule allows the dialled
  address, transport and port. Ranges are matched without being expanded.
- A flow to such a gateway that no rule allows is refused at admission (`not_entitled` to the node; local audit
  reason `no_matching_address_rule`) and reported as a `port_not_open` denial with the dialled internal address
  and port, one denial window per address and port. A flow whose node sends no dialled address is refused the same
  way, with the audit entry only. A DNS admission for such a gateway, which has no name, is refused.
- An allowed flow is forwarded to the address and port it dialled, unchanged. Each internal address reached is its
  own connection, reported with that address and no hostname.
- A heartbeat whose address rules no longer allow an open flow ends it, as a removed port rule does
  (`flows_ended_by_rule_change`); an admission decided just before that heartbeat is refused. A gateway that a
  heartbeat removed or turned from one kind into the other while a flow was being admitted is decided by the new
  state. An unchanged heartbeat re-checks nothing. A change of a gateway's address rules writes
  `policy_bundle_applied` with the rule count and the SHA-256 of the rules as enforced.
- An address rule entry that doesn't parse, or that touches 0.0.0.0/8, loopback, link-local (cloud metadata),
  multicast or broadcast, is dropped with one warning per rule, never widening a rule or failing the heartbeat. A
  subnet in CIDR form is not accepted: the Portal sends a subnet as the range it opens, without its network and
  broadcast addresses.
- A Connector without this change ignores `address_rules`; with the empty `port_rules` the Portal sends for such a
  gateway, it forwards nothing for it.
