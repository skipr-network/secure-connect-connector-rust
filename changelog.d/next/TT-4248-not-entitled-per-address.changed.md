operator-action: deploy the Portal with the TT-4248 Portal part before this Connector. A Connector deployed first sends refusals for a missing role that the older Portal records without their address until the Portal is updated.

- A device that is not entitled to an Internal addresses gateway is reported per internal address, transport and port
  it tries, as a refusal by the address rules is: each `not_entitled` denial carries the transport, the dialled
  internal address and port and the assigned address, with one denial window per address, transport and port, so a
  second address tried within the window is reported too. At most 100 such windows are open per device and gateway;
  the rest share one window for the gateway that names no address or port. While all 1,000 denial windows of the
  Connector are held, a refusal to an address with no window of its own joins that gateway window too, so at most
  one other window is closed early for it rather than one per address - for `not_entitled` and `port_not_open`
  alike; until windows close, such refusals are then reported without their address. A port-rule gateway's `not_entitled`
  denial is unchanged: one window per device and gateway, with the gateway's internal endpoints.
