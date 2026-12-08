operator-action: upgrade Connectors before nodes get the TT-3893 scripts; until then an address that changes owner on a node, with flows to an older Connector, carries no traffic.

- The Connector now confirms each flow release to the node's Gatekeeper (`POST /api/connector/{id}/release-result`,
  also for a flow it no longer knows) once the flow is gone from its flow table, and reports this on every poll
  (`X-Skipr-Connector-Capabilities: release-confirm`). A confirmation that fails is not retried by the Connector;
  Gatekeeper sends the release again (TT-3893 point 11).
- A release is confirmed from its own task, which takes one of the node's admission slots only if one is free:
  a confirmation never waits for a slot, so it never queues ahead of an admission, and the poll loop never waits
  to release a flow. A release Gatekeeper sends again while its confirmation is still in flight starts no second
  one; with no free slot the confirmation is left to the next re-send. A re-sent release is written to the audit
  log once within the 30-second released-flow memory.
- Against a Gatekeeper from before release confirmation (it answers the confirmation with `401`, `404` or `405`),
  the Connector logs this once per node at INFO instead of an ERROR for every released flow.
- Admission results, DNS admission results and release confirmations count as delivered only on a success status;
  a refused one is logged as not delivered. A connection to Gatekeeper that is not established within 5 seconds
  is given up.
- An admission is recorded only within 20 seconds of its arrival: one that gets no admission slot back by then, or
  reaches the flow table later, is refused without being recorded, so a release handled meanwhile is still
  remembered.
