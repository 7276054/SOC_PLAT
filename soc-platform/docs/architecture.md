# Architecture Notes

## Data flow

1. **Collection** — Filebeat (Linux syslog, firewall, Suricata/Snort EVE JSON,
   EDR JSON export, web/app logs) and Winlogbeat (Windows Security/System/
   Sysmon/PowerShell) ship raw events to Logstash over TLS on `5044`.
2. **Parsing** (`logstash/conf.d/10-15`) — each source type is parsed by a
   dedicated filter block, gated on `[fields][event.module]` set by the
   shipping Beat, so pipelines stay isolated and easy to extend per source.
3. **Enrichment** (`logstash/conf.d/20`) — GeoIP on external `source.ip`,
   RFC1918/allowlist CIDR tagging, a threat-intel indicator lookup against a
   `threat-intel-ips` index, and business-hours tagging.
4. **ECS normalization** (`logstash/conf.d/30`) — final field typing,
   `event.dataset` assignment, and a stable `event.id` fingerprint per raw
   event (distinct from the *alert* fingerprint described below).
5. **Storage** — events land in `logs-<module>-soc` data streams via the
   `logs-ecs-template.json` index template, ILM-managed.
6. **Correlation & dedup** (`correlation-engine/correlator.py`) — polls the
   log data streams per rule, groups matching events by a correlation key,
   applies thresholds/allowlists, and writes deduplicated alert documents to
   `alerts-soc` using a deterministic fingerprint as the document `_id`.
7. **Simple frequency detections** (`elastalert2/`) — rules that only need
   "N events matching X in Y minutes, grouped by field Z" run in ElastAlert2
   instead, using its built-in `query_key` grouping and `realert` cooldown.
8. **Dashboards** (`kibana/dashboards/*.ndjson`) — triage queue, threat
   hunting, incident detail, and metrics views over `alerts-soc` and
   `logs-*-soc`.
9. **Notification** — both the correlation engine and ElastAlert2 post to a
   shared Slack/Teams-compatible webhook, each enforcing their own
   cooldown/throttle so a still-active incident doesn't repage every cycle.

## Why two detection paths (custom engine + ElastAlert2)?

Some detections are pure frequency/spike conditions over a single grouping
field (failed logins per host, high-severity IDS signature hits) — ElastAlert2
handles these natively and needs no custom code.

Others require correlating *across* fields and event types within a single
incident — e.g. "5+ failed logins for user X, AND a subsequent success from a
source IP not in X's normal history" is not a single frequency count, it's a
stateful join across two conditions plus a historical baseline lookup.
That logic, plus idempotent fingerprint-based deduplication that survives
process restarts and overlapping polling windows, is why `correlator.py`
exists as a separate service rather than trying to force everything into
Logstash aggregate filters or ElastAlert2's rule types.

## Idempotency and the fingerprint document ID

Elasticsearch's `index` API with an explicit `_id` is upsert-by-default: if a
document with that `_id` already exists, writing to the same `_id` again
**replaces it in place** rather than creating a duplicate. The engine
exploits this by hashing `rule_id + sorted correlation-key field values`
(explicitly *excluding* any timestamp) into the alert's `_id`. Re-running a
rule on an overlapping time window, or restarting the service mid-cycle,
therefore always converges on the same document for the same underlying
incident — it updates `event_count` / `last_seen` instead of minting a new
alert.

## Data model: `alerts-soc`

Each document represents one *incident*, not one raw log line. Key fields:

- `alert.fingerprint` — the dedup key (also the document `_id`)
- `alert.correlation_key` — human-readable JSON of the entity fields that
  produced the fingerprint
- `alert.correlated_event_ids` — references back to the constituent raw
  `event.id` values (capped, see `config.yaml`), used by the Incident
  Detail dashboard to pull the full raw-event timeline for one alert
- `alert.event_count`, `alert.first_seen`, `alert.last_seen` — updated on
  every re-trigger within the lookback window
- `alert.severity_score` / `alert.severity_label` / `alert.queue` — output
  of the weighted severity model (asset criticality + user privilege +
  MITRE confidence)
- `alert.notification_last_sent_at` / `alert.notification_count` — cooldown
  bookkeeping, independent of `first_seen`/`last_seen`
- `alert.analyst_feedback` — set by triage analysts (`true_positive` /
  `false_positive`), feeds the tuning loop in
  `docs/tuning-and-fp-reduction.md`
