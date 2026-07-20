# Tuning Process & False-Positive Reduction Methodology

## Goal

Keep the main triage queue at a signal-to-noise ratio analysts can actually
work through. Every layer below exists to push volume down *before* an
event reaches an analyst, without silently dropping things that matter.

## Layer 1 — Thresholds, not single-event triggers

Detections that are inherently noisy at N=1 (auth failures, network
connection attempts) require a minimum event count in a time window before
they fire at all:

- Brute force: 5+ failed logins in 15 minutes, not 1 (`rules/brute_force_login.yaml`)
- Port scan: 15+ distinct destination ports in 5 minutes, not 1 (`rules/port_scan.yaml`)
- Failed login spike: 10+ failures in 5 minutes (`elastalert2/rules/failed_login_spike.yaml`)

High-confidence single-event detections (a named, high-severity IDS
signature match, a confirmed EDR malware detection) are the deliberate
exception — those are exempted from frequency gating because waiting for a
second occurrence of, say, a ransomware-family signature match is itself a
risk.

## Layer 2 — Allowlists and known-noise baselines

`correlation-engine/config.yaml` → `allowlist`:

- **IP allowlist** — infrastructure that is expected to be noisy by design
  (vulnerability scanners, patch management servers).
- **Service account allowlist** — automation accounts that legitimately
  authenticate frequently and shouldn't be scored against
  human-user brute-force thresholds.
- **Scheduled job windows** — a (host, user, time-range) triple treated as
  expected, e.g. a nightly backup job's own auth pattern.

These checks run *before* an event is even added to a correlation group
(`is_allowlisted()` in `correlator.py`), so allowlisted noise never inflates
`event_count` on a real incident it happens to share a correlation key with.

## Layer 3 — Contextual enrichment

Applied at the Logstash enrichment stage so every event carries the context
needed for scoring, before it ever reaches the correlation engine:

- **Internal vs. external source** — RFC1918 CIDR tagging
  (`internal_source_ip` / `internal_destination_ip`), used to soften or
  exclude internal-to-internal scan detections in `port_scan.yaml`.
- **Business hours** — `event.business_hours` boolean, available as a
  filter/facet for analysts and as an input for future rule tuning (e.g.
  weighting off-hours privileged logons higher).
- **Threat intel match** — `threat.indicator.matched_feed` /
  `threat.indicator.confidence`, looked up against a TI index; matches
  raise confidence, but *absence* of a match is not itself treated as
  exculpatory (most malicious infrastructure isn't on any feed yet).

## Layer 4 — Severity scoring and queue routing

Every alert gets a 0–100 score (`score_severity()` in `correlator.py`):

```
score = asset_criticality * 0.4 + user_privilege * 0.3 + mitre_confidence * 0.3
```

- **score >= 65** → main triage queue, notification sent (subject to cooldown)
- **35 <= score < 65** → review/low-priority queue, visible in Kibana, no page
- **score < 35** → discarded as noise (not written as an alert document at all)

Weights and thresholds live in `config.yaml`, not hardcoded, specifically so
they can be adjusted from analyst feedback without a code change.

## Layer 5 — Deduplication and cooldown (separate from FP reduction, but related)

Fingerprint-based idempotent writes (see `docs/architecture.md`) mean a
single ongoing incident updates one document instead of flooding the queue
with near-duplicate alerts. The `cooldown_minutes` setting per rule
independently throttles *notifications* for that same fingerprint — an
alert can keep accumulating `event_count` in the background without paging
the on-call analyst again every 30 seconds.

## The feedback loop

1. Analysts triage an alert in Kibana and set `alert.analyst_feedback` to
   `true_positive` or `false_positive` (via a Kibana Lens/Discover bulk
   edit action, or a small triage UI backed by the ES update API — not
   included in this reference implementation, but the field is already
   modeled in `elasticsearch/index-templates/alerts-template.json`).
2. The **False-Positive Rate Over Time** panel on the SOC Metrics dashboard
   (`kibana/dashboards/metrics.ndjson`) tracks the `false_positive` /
   `true_positive` ratio per rule per week.
3. Run a periodic tuning review (recommended: every 2 weeks for the first
   quarter after go-live, then monthly):
   - Rule with a sustained false-positive rate above ~30% → raise its
     `threshold` values, add contributing hosts/users to the allowlist, or
     lower its `base_confidence` (which lowers `severity_score`, pushing it
     toward the review queue instead of main).
   - Rule with zero true positives over a long window and low volume →
     leave as-is (cheap insurance) unless it's consuming meaningful analyst
     time.
   - Rule with alerts consistently *missed* until real incident review
     (false negatives found retrospectively) → lower its threshold or
     broaden its correlation key, and consider promoting it from ElastAlert2
     frequency-only logic to the correlation engine if it needs
     cross-field/state logic.
4. Record threshold/allowlist changes with a date and reason (a short
   CHANGELOG entry per rule file is sufficient) so score drift over time is
   auditable — this matters if an analyst later asks "why didn't this fire."

## What this methodology deliberately does not do

It does not suppress an alert purely because a similar one fired before
without confirmed false-positive feedback — recurrence isn't evidence of
benignity on its own. Suppression is earned by allowlist membership or
analyst-confirmed false positives, not by frequency of occurrence.
