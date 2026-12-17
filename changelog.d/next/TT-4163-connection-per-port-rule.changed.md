operator-action: deploy the Portal with TT-4064 (TT-4164) first, then Gatekeeper with `assigned_vpn_ip` (TT-4162) on the nodes, then this Connector; an older Portal rejects a `port_not_open` denial, and the Connector drops a rejected report.

- A Private Gateway connection is now one device's access to one port rule of a gateway within one session, not to
  the whole gateway: opening :8080 and then :443 gives two connections, each with its own `established` and `ended`
  report. A TCP+UDP rule is one connection for both transports; a TCP rule and a UDP rule on the same port are two.
  A flow from a node that sends no dialled identity is still one connection per gateway (spec §B.22 point 1).
- An `established` report carries the addresses of the connection's first flow: `gateway_hostname`, `transport`,
  `destination_port`, `internal_host`, `internal_port`, `internal_ip` (for a host configured by name, from the DNS
  cache; left out when the cache holds none) and `assigned_vpn_ip` (from the node's admission; left out when the
  node sends none). A field the Connector does not know is left out (spec §B.22 point 5).
- An admitted flow to a port no rule of its gateway opens is now reported as a `denied` event with reason
  `port_not_open`, carrying `gateway_hostname`, `transport`, `destination_port` and `assigned_vpn_ip`, and never as
  `established`. Its repeats are collapsed per device, gateway, dialled transport and dialled port. The flow is still
  admitted, its packets still dropped and the node still answered as before. A rule added for that port while the
  flow is open establishes its connection at that heartbeat (spec §B.22 points 1 and 3).
- An access removal ends every open connection of the device and gateway, each with its own `ended` report whose
  `flows_ended` counts that connection's own flows.
- A state file from the previous version still loads; its open connections end as `connector_restart` at start, as
  before.
