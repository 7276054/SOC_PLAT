#!/usr/bin/env python3
"""
correlator.py — SOC event correlation / deduplication / severity-scoring engine.

What this does, end to end:
  1. Loads global config (allowlists, severity weights, cooldowns) and a set
     of per-detection rule YAML files.
  2. For each rule, queries Elasticsearch for raw events in the current
     window that match the rule's data source / category filters.
  3. Groups ("correlates") those raw events by the rule's correlation key
     (e.g. user.name, or source.ip+destination.ip) so that N related raw
     events become ONE candidate incident, not N alerts.
  4. Applies the rule's threshold (minimum event count, distinct ports,
     geo-velocity, etc.) — below threshold, nothing is created.
  5. Applies allowlist / baseline exclusions (known-good IPs, service
     accounts, scheduled-job windows, business-hours context).
  6. Computes a deterministic fingerprint = sha256(rule_id + sorted
     correlation-key field values) and uses it as the Elasticsearch
     document _id for the alert. This makes the write idempotent: replaying
     the same underlying events, or re-running the rule on overlapping
     windows, updates the *same* alert document (increments event_count,
     bumps last_seen) instead of creating a duplicate.
  7. Checks whether an alert with that fingerprint already exists and is
     still "open" within the rule's lookback window:
       - yes -> update event_count / last_seen / correlated_event_ids
       - no  -> create a new alert document
  8. Computes a 0-100 severity score from asset criticality + user
     privilege + MITRE technique confidence, and routes the alert to the
     "main" triage queue, a "review" (low-priority) queue, or discards it
     as noise, per config.yaml thresholds.
  9. Sends a notification (webhook/email) only if the alert is in the main
     queue AND the cooldown period since the last notification for this
     fingerprint has elapsed (throttling repeat notifications).

This script is intentionally a single readable module rather than a
framework — split it into packages as your rule count grows. It is meant to
be run as a long-lived process (systemd service / container) that loops on
`engine.poll_interval_seconds`.
"""

import hashlib
import json
import logging
import math
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
import yaml
from elasticsearch import Elasticsearch

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
log = logging.getLogger("correlator")

BASE_DIR = Path(__file__).parent
CONFIG_PATH = BASE_DIR / "config.yaml"
RULES_DIR = BASE_DIR / "rules"


# --------------------------------------------------------------------------
# Config / rule loading
# --------------------------------------------------------------------------

def _expand_env(value):
    """Expand ${VAR} references in config strings from the environment."""
    if isinstance(value, str) and value.startswith("${") and value.endswith("}"):
        return os.environ.get(value[2:-1], "")
    return value


def load_config():
    with open(CONFIG_PATH) as f:
        cfg = yaml.safe_load(f)
    cfg["elasticsearch"]["username"] = _expand_env(cfg["elasticsearch"]["username"])
    cfg["elasticsearch"]["password"] = _expand_env(cfg["elasticsearch"]["password"])
    cfg["notifications"]["webhook_url"] = _expand_env(cfg["notifications"]["webhook_url"])
    return cfg


def load_rules():
    rules = []
    for path in sorted(RULES_DIR.glob("*.yaml")):
        with open(path) as f:
            rules.append(yaml.safe_load(f))
    return rules


# --------------------------------------------------------------------------
# Fingerprinting (dedup key) — deterministic, timestamp-free
# --------------------------------------------------------------------------

def compute_fingerprint(rule_id: str, entity_values: dict) -> str:
    """
    Deterministic fingerprint used as the Elasticsearch _id for the alert.
    Built from rule_id + SORTED entity field values — never from a
    timestamp — so the same underlying "who/what" always maps to the same
    document, making writes idempotent across re-processing / restarts.
    """
    canonical = rule_id + "|" + "|".join(
        f"{k}={entity_values[k]}" for k in sorted(entity_values)
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# Allowlist / exclusion checks
# --------------------------------------------------------------------------

def is_allowlisted(event: dict, cfg: dict) -> bool:
    allow = cfg["allowlist"]
    src_ip = event.get("source", {}).get("ip")
    user = event.get("user", {}).get("name")
    host = event.get("host", {}).get("name")

    if src_ip and src_ip in allow.get("ips", []):
        return True
    if user and user in allow.get("service_accounts", []):
        return True

    for job in allow.get("scheduled_job_windows", []):
        if job.get("host") == host and job.get("user") == user:
            if _within_hour_range(event.get("@timestamp"), job.get("hours")):
                return True
    return False


def _within_hour_range(ts_iso: str, hour_range: str) -> bool:
    if not ts_iso or not hour_range:
        return False
    try:
        start_s, end_s = hour_range.split("-")
        ts = datetime.fromisoformat(ts_iso.replace("Z", "+00:00"))
        start_h, start_m = map(int, start_s.split(":"))
        end_h, end_m = map(int, end_s.split(":"))
        start = ts.replace(hour=start_h, minute=start_m, second=0, microsecond=0)
        end = ts.replace(hour=end_h, minute=end_m, second=0, microsecond=0)
        return start <= ts <= end
    except Exception:
        return False


# --------------------------------------------------------------------------
# Severity scoring
# --------------------------------------------------------------------------

def score_severity(rule: dict, cfg: dict, sample_event: dict) -> tuple[int, str]:
    weights = cfg["severity_scoring"]["weights"]
    asset_scores = cfg["severity_scoring"]["asset_criticality_scores"]
    priv_scores = cfg["severity_scoring"]["user_privilege_scores"]

    # Asset criticality: look up host asset-class tag (falls back to default)
    host_tag = sample_event.get("host", {}).get("asset_class", "default")
    asset_score = asset_scores.get(host_tag, asset_scores["default"])

    # User privilege: naive heuristic — replace with a real directory lookup
    user = (sample_event.get("user", {}).get("name") or "").lower()
    if user in ("administrator", "root") or "admin" in user:
        priv_score = priv_scores.get("local_admin", 50)
    elif "svc_" in user:
        priv_score = priv_scores.get("service_account", 20)
    else:
        priv_score = priv_scores.get("standard_user", 30)

    # MITRE confidence: from rule definition, mapped to a numeric scale
    confidence_map = {"high": 90, "medium": 60, "low": 30}
    mitre_score = confidence_map.get(rule.get("mitre", {}).get("base_confidence", "medium"), 60)

    total = (
        asset_score * weights["asset_criticality"]
        + priv_score * weights["user_privilege"]
        + mitre_score * weights["mitre_confidence"]
    )
    total = round(total)

    if total >= cfg["severity_scoring"]["main_queue_threshold"]:
        label = "high"
    elif total >= cfg["severity_scoring"]["low_confidence_threshold"]:
        label = "medium"
    else:
        label = "low"
    return total, label


def route_queue(score: int, cfg: dict) -> str | None:
    s = cfg["severity_scoring"]
    if score < s["low_confidence_threshold"]:
        return None  # discard as noise — not written as an alert at all
    if score >= s["main_queue_threshold"]:
        return "main"
    return "review"


# --------------------------------------------------------------------------
# Elasticsearch queries per rule type
# --------------------------------------------------------------------------

def fetch_candidate_events(es: Elasticsearch, cfg: dict, rule: dict) -> list[dict]:
    """Pull raw events for this rule's window from the logs index pattern."""
    window_minutes = rule["window_minutes"]
    since = (datetime.now(timezone.utc) - timedelta(minutes=window_minutes)).isoformat()

    query = {
        "bool": {
            "filter": [
                {"range": {"@timestamp": {"gte": since}}},
                {"term": {"event.category": rule["data_source"]["event_category"]}},
            ]
        }
    }
    resp = es.search(
        index=rule["data_source"]["index_pattern"],
        query=query,
        size=2000,
        sort=[{"@timestamp": "asc"}],
    )
    return [hit["_source"] | {"_id": hit["_id"]} for hit in resp["hits"]["hits"]]


def group_by_correlation_key(events: list[dict], key_fields: list[str]) -> dict:
    groups: dict[tuple, list[dict]] = {}
    for ev in events:
        key_values = []
        ok = True
        for field in key_fields:
            val = _dig(ev, field)
            if val is None:
                ok = False
                break
            key_values.append((field, val))
        if not ok:
            continue
        groups.setdefault(tuple(key_values), []).append(ev)
    return groups


def _dig(d: dict, dotted_key: str):
    cur = d
    for part in dotted_key.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


# --------------------------------------------------------------------------
# Threshold evaluation (rule-specific)
# --------------------------------------------------------------------------

def meets_threshold(rule: dict, group_events: list[dict]) -> bool:
    rule_id = rule["rule_id"]
    thresh = rule["threshold"]

    if rule_id == "R-001-brute-force-then-success":
        failed = [e for e in group_events if e.get("event", {}).get("action") == "logon-failed"]
        success = [e for e in group_events if e.get("event", {}).get("action") == "logon"]
        if len(failed) < thresh["failed_logon_count_min"]:
            return False
        if thresh.get("require_success_after_failures") and not success:
            return False
        return True

    if rule_id == "R-003-port-scan":
        distinct_ports = {e.get("destination", {}).get("port") for e in group_events}
        distinct_ports.discard(None)
        return len(distinct_ports) >= thresh["distinct_destination_ports_min"]

    if rule_id == "R-002-impossible-travel":
        return _check_impossible_travel(group_events, thresh)

    # Fallback: generic minimum event count if a rule doesn't define custom logic
    return len(group_events) >= thresh.get("min_event_count", 1)


def _haversine_km(lat1, lon1, lat2, lon2) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dlambda / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def _check_impossible_travel(events: list[dict], thresh: dict) -> bool:
    successes = [e for e in events if e.get("event", {}).get("action") == "logon"]
    successes.sort(key=lambda e: e.get("@timestamp", ""))
    for i in range(1, len(successes)):
        a, b = successes[i - 1], successes[i]
        geo_a = a.get("source", {}).get("geo", {}).get("location")
        geo_b = b.get("source", {}).get("geo", {}).get("location")
        if not geo_a or not geo_b:
            continue
        dist_km = _haversine_km(geo_a["lat"], geo_a["lon"], geo_b["lat"], geo_b["lon"])
        if dist_km < thresh["min_distance_km"]:
            continue
        t_a = datetime.fromisoformat(a["@timestamp"].replace("Z", "+00:00"))
        t_b = datetime.fromisoformat(b["@timestamp"].replace("Z", "+00:00"))
        hours = max((t_b - t_a).total_seconds() / 3600.0, 1e-6)
        speed_kmh = dist_km / hours
        if speed_kmh > thresh["max_plausible_speed_kmh"]:
            return True
    return False


# --------------------------------------------------------------------------
# Alert upsert (dedup + cooldown) and notification
# --------------------------------------------------------------------------

def upsert_alert(es: Elasticsearch, cfg: dict, rule: dict, key_values: tuple,
                  group_events: list[dict]) -> tuple[dict, bool]:
    """
    Idempotent write: fingerprint is the document _id. Returns
    (alert_doc, is_new_alert).
    """
    entity_values = {k: v for k, v in key_values}
    fingerprint = compute_fingerprint(rule["rule_id"], entity_values)

    alerts_index = cfg["elasticsearch"]["alerts_index"]
    lookback_minutes = rule.get("lookback_minutes", cfg["engine"]["default_lookback_minutes"])
    now = datetime.now(timezone.utc)

    existing = None
    if es.exists(index=alerts_index, id=fingerprint):
        existing = es.get(index=alerts_index, id=fingerprint)["_source"]
        last_seen = datetime.fromisoformat(existing["alert"]["last_seen"].replace("Z", "+00:00"))
        if existing["alert"]["status"] == "closed" or (now - last_seen) > timedelta(minutes=lookback_minutes):
            existing = None  # treat as a fresh incident; prior one aged out or was closed

    sample_event = group_events[-1]
    score, _ = score_severity(rule, cfg, sample_event)
    queue = route_queue(score, cfg)
    if queue is None:
        log.debug("Rule %s / fingerprint %s scored %d — below noise threshold, discarding",
                   rule["rule_id"], fingerprint, score)
        return None, False

    event_ids = [e["_id"] for e in group_events][-cfg["engine"]["max_correlated_event_ids_stored"]:]

    if existing:
        alert = existing["alert"]
        alert["event_count"] = alert.get("event_count", 0) + len(group_events)
        alert["last_seen"] = now.isoformat()
        alert["correlated_event_ids"] = list(
            {*alert.get("correlated_event_ids", []), *event_ids}
        )[: cfg["engine"]["max_correlated_event_ids_stored"]]
        alert["severity_score"] = score
        doc = {"alert": alert, "@timestamp": alert["first_seen"]}
        is_new = False
    else:
        doc = {
            "@timestamp": now.isoformat(),
            "alert": {
                "fingerprint": fingerprint,
                "rule_id": rule["rule_id"],
                "rule_name": rule["name"],
                "status": "open",
                "severity_score": score,
                "severity_label": "high" if queue == "main" else "medium",
                "confidence": rule.get("mitre", {}).get("base_confidence", "medium"),
                "queue": queue,
                "mitre_technique": rule.get("mitre", {}).get("technique_id"),
                "correlation_key": json.dumps(entity_values, sort_keys=True),
                "event_count": len(group_events),
                "first_seen": now.isoformat(),
                "last_seen": now.isoformat(),
                "notification_last_sent_at": None,
                "notification_count": 0,
                "correlated_event_ids": event_ids,
                "analyst_feedback": None,
                "entity": {
                    "source_ip": entity_values.get("source.ip"),
                    "user_name": entity_values.get("user.name"),
                    "host_name": entity_values.get("host.name"),
                },
            },
        }
        is_new = True

    es.index(index=alerts_index, id=fingerprint, document=doc)
    return doc, is_new


def maybe_notify(es: Elasticsearch, cfg: dict, rule: dict, doc: dict, is_new: bool):
    alert = doc["alert"]
    if alert["queue"] not in cfg["notifications"]["only_notify_queues"]:
        return

    cooldown = rule.get("cooldown_minutes", cfg["engine"]["default_cooldown_minutes"])
    now = datetime.now(timezone.utc)
    last_sent = alert.get("notification_last_sent_at")
    if last_sent:
        last_sent_dt = datetime.fromisoformat(last_sent.replace("Z", "+00:00"))
        if (now - last_sent_dt) < timedelta(minutes=cooldown):
            log.info("Suppressing repeat notification for %s (cooldown active)",
                      alert["fingerprint"])
            return

    payload = {
        "text": (
            f"*{alert['rule_name']}* ({'NEW' if is_new else 'UPDATED'})\n"
            f"Severity: {alert['severity_score']} ({alert['severity_label']}) | "
            f"MITRE: {alert.get('mitre_technique')}\n"
            f"Entity: {alert['correlation_key']}\n"
            f"Event count: {alert['event_count']} | "
            f"First seen: {alert['first_seen']} | Last seen: {alert['last_seen']}\n"
            f"Fingerprint: {alert['fingerprint']}"
        )
    }
    webhook_url = cfg["notifications"]["webhook_url"]
    if webhook_url:
        try:
            requests.post(webhook_url, json=payload, timeout=5)
        except requests.RequestException as e:
            log.warning("Notification webhook failed: %s", e)

    alert["notification_last_sent_at"] = now.isoformat()
    alert["notification_count"] = alert.get("notification_count", 0) + 1
    es.index(index=cfg["elasticsearch"]["alerts_index"], id=alert["fingerprint"], document=doc)


# --------------------------------------------------------------------------
# Main loop
# --------------------------------------------------------------------------

def run_rule(es: Elasticsearch, cfg: dict, rule: dict):
    events = fetch_candidate_events(es, cfg, rule)
    events = [e for e in events if not is_allowlisted(e, cfg)]
    groups = group_by_correlation_key(events, rule["correlation_key_fields"])

    for key_values, group_events in groups.items():
        if not meets_threshold(rule, group_events):
            continue
        result = upsert_alert(es, cfg, rule, key_values, group_events)
        if result is None:
            continue
        doc, is_new = result
        maybe_notify(es, cfg, rule, doc, is_new)
        log.info(
            "Rule %s: %s alert for %s (severity=%d, queue=%s, events=%d)",
            rule["rule_id"], "created" if is_new else "updated",
            doc["alert"]["correlation_key"], doc["alert"]["severity_score"],
            doc["alert"]["queue"], doc["alert"]["event_count"],
        )


def main():
    cfg = load_config()
    rules = load_rules()
    es = Elasticsearch(
        cfg["elasticsearch"]["hosts"],
        basic_auth=(cfg["elasticsearch"]["username"], cfg["elasticsearch"]["password"]),
    )

    log.info("Loaded %d rules. Starting correlation loop (interval=%ss).",
              len(rules), cfg["engine"]["poll_interval_seconds"])

    while True:
        for rule in rules:
            try:
                run_rule(es, cfg, rule)
            except Exception:
                log.exception("Rule %s failed this cycle", rule.get("rule_id"))
        time.sleep(cfg["engine"]["poll_interval_seconds"])


if __name__ == "__main__":
    main()
