operator-action: deploy in this order: the Portal with TT-4239, then the Gatekeeper with TT-4237 on the nodes, then this Connector.

- A `not_entitled` denial now carries the addresses of the window's first refusal (TT-4234): `gateway_hostname` (the
  looked-up hostname without a port, left out when it is longer than a DNS name, or the dialled gateway address with
  `destination_port`), `assigned_vpn_ip`, and where the gateway leads, `internal_endpoints` (at most 5 different
  `{internal_host, internal_port}` of all the port rules of the policy that refused the device, ordered by external
  port and then transport; a TCP and a UDP rule to one host and port are one) and `internal_endpoints_more` (how many
  further endpoints there are).
- A `not_entitled` window is one per device, gateway and reason, whatever was dialled: a refused lookup and refused
  flows to one or more ports are one report and one follow-up, both with the first refusal's addresses. They are kept
  with the window in `connection-events.json`; a window saved by an older Connector gives a follow-up without them.
- The DNS admission and the `name_not_found` note now read the node's optional `assigned_vpn_ip` leniently: a missing or
  unusable value is left out and never refuses the admission or drops the note. A `name_not_found` window keeps its
  first lookup's assigned IP and reports it on the first report and the follow-up.
- Every other denial reason, and `port_not_open`, reports as before.
