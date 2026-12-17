operator-action: deploy the Portal with TT-4167 before this Connector; an older Portal rejects the new report kind, and the Connector drops a rejected report.

- The Connector takes the node's `name_not_found` note from the long poll (a device looked up a name under the
  Enterprise's own domains that is no Private Gateway hostname and does not exist) and reports it on the heartbeat as a
  `name_not_found` connection event: the name, its own domain, the device key and the session, without a gateway. The
  note's signature is checked as for an admission; a note that fails it is dropped without a report. No entitlement or
  lease is checked (TT-4065, TT-4171).
- Repeats are collapsed like denials: one window per device key, name and session, with the same 10-minute quiet and
  60-minute maximum, the first lookup sent at once and the repeats in one follow-up. Up to 1,000 of these windows are
  open at once, a pool apart from the 1,000 denial windows. When all are open, a note that would open another is
  dropped without a report and counted in the local audit log (`name_not_found_notes_dropped`); no window is closed
  early. A restart closes them all.
- A full report queue drops these reports first, oldest first, then denials. A heartbeat sends them last: they take
  only the places the other reports leave, so a backlog of them never delays denials, establishments or ends.
- The local audit log gets `name_not_found_reported` with the report id only, never the name or the device key. A
  report is forgotten for the audit log only once its entry is written, so a failed write is retried on the next
  heartbeat instead of being lost.
- A note with an empty name or domain, or one longer than 253 characters, is dropped.
- Rolling back to an older Connector while such a report is still queued makes it read `connection-events.json` as
  corrupt and start with empty connection-event state.
