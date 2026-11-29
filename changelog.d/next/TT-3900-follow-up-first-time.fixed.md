operator-action: deploy the Portal with TT-3900 before this Connector; an older Portal rejects a follow-up without a first time, and the Connector drops a rejected report.

- A repeated-denial follow-up now carries the repeats' own first and last time; it carried the first denial's time as
  its first time. The 60-minute cap still counts from the first denial. A window saved by a Connector before this
  change does not know its first repeat's time and sends its follow-up without one (TT-3900).
