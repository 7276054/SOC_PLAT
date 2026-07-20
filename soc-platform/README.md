# Real-Time SOC Log Analysis Platform (ELK Stack)

A SIEM-style detection and triage platform built on Elasticsearch, Logstash, Kibana, and Beats — with a custom event-correlation and deduplication engine, threshold- and allowlist-based false-positive suppression, and severity-scored alert routing.

> Ingests logs from Windows, Linux, firewalls, IDS/IPS, EDR, and web servers → normalizes to the Elastic Common Schema → correlates related raw events into single incidents → deduplicates and throttles alerts via a deterministic fingerprint → surfaces everything on SIEM-style Kibana dashboards.

## Table of contents

- [Architecture](#architecture)
- [Features](#features)
- [Repository structure](#repository-structure)
- [Prerequisites](#prerequisites)
- [Setup — local test environment (Windows)](#setup--local-test-environment-windows)
- [Setup — production deployment](#setup--production-deployment)
- [Verifying it works](#verifying-it-works)
- [Screenshots](#screenshots)
- [Tuning and false-positive reduction](#tuning-and-false-positive-reduction)
- [Troubleshooting](#troubleshooting)
- [License](#license)

## Architecture

```
Beats (Filebeat / Winlogbeat / Packetbeat)
        │  raw logs
        ▼
Logstash (parse → enrich → ECS-normalize)
        │
        ▼
Elasticsearch (logs-* data streams)
        │
        ├── Correlation Engine (Python) ── groups events, dedups via
        │        fingerprint _id, scores severity, routes to queue
        │
        └── ElastAlert2 ── simple frequency/spike rules
        ▼
Kibana dashboards
  - Alert Triage Queue
  - Threat Hunting
  - Incident Detail
  - SOC Metrics (MTTD, volume trend, top offenders, FP rate)
```

See [`docs/architecture.md`](docs/architecture.md) for the full design rationale, including why detection logic is split between a custom correlation engine and ElastAlert2, and how the fingerprint-based deduplication guarantees idempotent writes.

## Features

- **Multi-source ingestion** — Windows Event Logs, Linux syslog, firewall logs, Suricata/Snort, EDR exports, and web/app server logs, normalized to ECS.
- **Event correlation** — related raw events (e.g. repeated failed logins + a subsequent success from a new location) become one incident, not one alert per log line.
- **Deterministic deduplication** — a SHA-256 fingerprint of `rule_id + entity fields` (never a timestamp) is used as the Elasticsearch document `_id`, so re-processing the same underlying activity always updates one document instead of creating duplicates.
- **False-positive reduction** — minimum event thresholds, IP/service-account allowlists, scheduled-job baselining, GeoIP and threat-intel enrichment, and a weighted severity score that routes low-confidence alerts to a review queue instead of paging anyone.
- **Notification throttling** — a per-fingerprint cooldown window prevents an ongoing incident from re-notifying every poll cycle.
- **SIEM-style dashboards** — triage queue, threat hunting, incident detail, and metrics (MTTD, alert volume trend, top offending IPs/users, false-positive rate).

## Repository structure

```
soc-platform/
├── filebeat/                  Filebeat config (Linux, firewall, IDS, EDR, web logs)
├── winlogbeat/                Winlogbeat config (Windows Event Logs)
├── logstash/
│   ├── pipelines.yml
│   └── conf.d/                Numbered filter stages: parse -> enrich -> normalize -> output
├── elasticsearch/
│   ├── index-templates/       ECS-mapped logs template, alerts index template
│   └── ingest-pipelines/      GeoIP ingest-pipeline alternative
├── correlation-engine/
│   ├── correlator.py          Core correlation / dedup / scoring service
│   ├── config.yaml            Allowlists, thresholds, cooldowns, notification config
│   └── rules/                 Per-detection rule definitions (YAML)
├── elastalert2/
│   ├── config.yaml
│   └── rules/                 Simple frequency/spike rules
├── kibana/dashboards/         NDJSON saved-object exports, ready to import
└── docs/
    ├── architecture.md
    ├── tuning-and-fp-reduction.md
    └── screenshots/           Drop your own captured screenshots here (see below)
```

## Prerequisites

| Requirement | Notes |
|---|---|
| Docker Desktop | For the local test cluster. Requires WSL2 on Windows. |
| Elasticsearch + Kibana 8.x | Local (Docker) or an existing cluster |
| Logstash 8.x | Same major version as your ES cluster |
| Python 3.10+ | For the correlation engine |
| `curl` | Built into Windows 10/11 |

## Setup — local test environment (Windows)

All commands below are for `cmd.exe`. If you're using PowerShell, replace line-continuation backslashes with a trailing backtick.

### 1. Start Docker Desktop

Launch it from the Start menu and wait for the whale icon in the system tray to stop animating. Confirm it's ready:

```cmd
docker info
```

### 2. Create the network and start Elasticsearch + Kibana

```cmd
docker network create soc-net

docker run -d --name es --net soc-net -p 9200:9200 -e discovery.type=single-node -e xpack.security.enabled=false -e "ES_JAVA_OPTS=-Xms1g -Xmx1g" docker.elastic.co/elasticsearch/elasticsearch:8.11.1

docker run -d --name kibana --net soc-net -p 5601:5601 -e ELASTICSEARCH_HOSTS=http://es:9200 docker.elastic.co/kibana/kibana:8.11.1
```

Confirm both containers are up:

```cmd
docker ps
```

Expected output:

```
CONTAINER ID   IMAGE                                            STATUS         PORTS                    NAMES
a1b2c3d4e5f6   docker.elastic.co/elasticsearch/elasticsearch  Up 2 minutes   0.0.0.0:9200->9200/tcp   es
f6e5d4c3b2a1   docker.elastic.co/kibana/kibana                 Up 1 minute    0.0.0.0:5601->5601/tcp   kibana
```

![Docker Desktop showing both containers running](docs/screenshots/01-docker-ps.png)

### 3. Verify Elasticsearch is reachable

```cmd
curl http://localhost:9200
```

Expected output:

```json
{
  "name" : "a1b2c3d4e5f6",
  "cluster_name" : "docker-cluster",
  "version" : { "number" : "8.11.1" },
  "tagline" : "You Know, for Search"
}
```

![curl response from Elasticsearch](docs/screenshots/02-es-health.png)

If this times out or refuses to connect, see [Troubleshooting](#troubleshooting) before continuing.

### 4. Load Elasticsearch templates and the ingest pipeline

```cmd
cd soc-platform\elasticsearch

curl -X PUT "http://localhost:9200/_index_template/logs-ecs-template" -H "Content-Type: application/json" -d @index-templates\logs-ecs-template.json

curl -X PUT "http://localhost:9200/_index_template/alerts-template" -H "Content-Type: application/json" -d @index-templates\alerts-template.json

curl -X PUT "http://localhost:9200/_ingest/pipeline/geoip-enrich" -H "Content-Type: application/json" -d @ingest-pipelines\geoip-enrich.json

curl -X PUT "http://localhost:9200/alerts-soc"
```

Each command should return `{"acknowledged":true}`.

### 5. Set environment variables

```cmd
set ES_LOGSTASH_WRITER_USER=elastic
set ES_LOGSTASH_WRITER_PASSWORD=changeme
set ES_TI_LOOKUP_USER=elastic
set ES_TI_LOOKUP_PASSWORD=changeme
set ES_CORRELATOR_USER=elastic
set ES_CORRELATOR_PASSWORD=changeme
set ES_ELASTALERT_USER=elastic
set ES_ELASTALERT_PASSWORD=changeme
set SOC_ALERT_WEBHOOK_URL=https://hooks.slack.com/services/XXX/YYY/ZZZ
```

Since local testing runs with `xpack.security.enabled=false`, these can be dummy values — but also remove the `user =>` / `password =>` lines from `logstash\conf.d\20-enrich.conf` and `90-output.conf`, since Logstash will otherwise try to authenticate against a cluster that has no auth enabled.

### 6. Deploy Logstash

```cmd
docker run -d --name logstash --net soc-net -p 5044:5044 -v "%cd%\..\logstash\conf.d:/usr/share/logstash/pipeline" -v "%cd%\..\logstash\pipelines.yml:/usr/share/logstash/config/pipelines.yml" docker.elastic.co/logstash/logstash:8.11.1
```

Check its logs for parse errors on startup:

```cmd
docker logs -f logstash
```

### 7. Deploy Winlogbeat (Windows Event Logs)

Run as Administrator:

```cmd
copy soc-platform\winlogbeat\winlogbeat.yml "C:\Program Files\Winlogbeat\winlogbeat.yml"
cd "C:\Program Files\Winlogbeat"
winlogbeat.exe -e
```

For Linux/firewall/IDS/EDR/web-server sources, deploy `filebeat/filebeat.yml` on those hosts instead — see [`docs/architecture.md`](docs/architecture.md).

### 8. Verify events are landing

```cmd
curl "http://localhost:9200/logs-*-soc/_search?size=1&sort=@timestamp:desc"
```

You should see ECS-normalized documents with `event.module`, `event.action`, `host.name`, etc.

### 9. Run the correlation engine

```cmd
cd soc-platform\correlation-engine
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python correlator.py
```

Expected console output once it's polling:

```
2026-07-20 10:14:02 INFO [correlator] Loaded 3 rules. Starting correlation loop (interval=30s).
2026-07-20 10:14:32 INFO [correlator] Rule R-001-brute-force-then-success: created alert for {"user.name": "jsmith"} (severity=78, queue=main, events=6)
```

![Correlation engine running and logging a created alert](docs/screenshots/03-correlator-running.png)

Leave this running in its own terminal window. For anything beyond local testing, run it via Task Scheduler or wrap it as a Windows service with NSSM (https://nssm.cc/).

### 10. Run ElastAlert2 (optional, for the simpler frequency rules)

```cmd
pip install elastalert2
cd soc-platform\elastalert2
elastalert-create-index --config config.yaml
elastalert --config config.yaml --verbose
```

### 11. Import Kibana dashboards

```cmd
cd soc-platform\kibana\dashboards
for %f in (*.ndjson) do curl -X POST "http://localhost:5601/api/saved_objects/_import?overwrite=true" -H "kbn-xsrf: true" -F file=@%f
```

Then open **http://localhost:5601** → **Dashboards** in the Kibana UI. You should see:

- `SOC - Alert Triage Queue`
- `SOC - Threat Hunting`
- `SOC - Incident Detail`
- `SOC - Metrics`

![Kibana Alert Triage Queue dashboard](docs/screenshots/04-kibana-triage-queue.png)

## Setup — production deployment

Point `elasticsearch.hosts` in `correlation-engine/config.yaml`, the Logstash output config, and the Beats `output.logstash.hosts` at your real cluster/Logstash endpoints instead of `localhost`, enable TLS and the `xpack.security` credentials referenced throughout the configs, and run the correlation engine and ElastAlert2 as long-lived services (systemd unit on Linux, or a Windows service via NSSM). Full deployment order is in the top of [`docs/architecture.md`](docs/architecture.md).

## Verifying it works — end-to-end smoke test

1. Generate failed logins on a monitored host (e.g. mistype a Windows login a few times, or `ssh` with a wrong password on a Linux box running Filebeat).
2. Confirm raw events land in `logs-*-soc`.
3. Once the rule threshold is crossed, confirm a document appears in `alerts-soc`:
   ```cmd
   curl "http://localhost:9200/alerts-soc/_search?pretty"
   ```
4. Confirm it shows up in the **Alert Triage Queue** dashboard.
5. Confirm a webhook notification fires.
6. Repeat the same activity within the lookback window and confirm `event_count` / `last_seen` update on the **same** alert `_id` rather than creating a new document:
   ```cmd
   curl "http://localhost:9200/alerts-soc/_doc/<fingerprint>?pretty"
   ```

## Screenshots

This README references screenshots under [`docs/screenshots/`](docs/screenshots/) that aren't included in this repo yet — add your own as you complete each setup step, using these filenames so the links above resolve:

| File | What to capture |
|---|---|
| `01-docker-ps.png` | `docker ps` showing `es` and `kibana` both `Up` |
| `02-es-health.png` | `curl http://localhost:9200` JSON response |
| `03-correlator-running.png` | `correlator.py` terminal output after it creates an alert |
| `04-kibana-triage-queue.png` | The Kibana Alert Triage Queue dashboard in a browser |

## Tuning and false-positive reduction

See [`docs/tuning-and-fp-reduction.md`](docs/tuning-and-fp-reduction.md) for the full methodology — threshold gating, allowlists, contextual enrichment, severity scoring, and the analyst-feedback tuning loop.

## Troubleshooting

**`curl: (7) Failed to connect to localhost:9200`**
Elasticsearch container isn't up yet, crashed, or isn't port-mapped. Check:
```cmd
docker ps -a
docker logs es
```
A common Windows/WSL2 cause is `vm.max_map_count` being too low inside the Docker VM:
```cmd
wsl -d docker-desktop
sysctl -w vm.max_map_count=262144
exit
```
Then remove and recreate the container (step 2 above).

**Docker Desktop `npipe` connection error**
Docker Desktop isn't running. Launch it from the Start menu and wait for the tray icon to finish starting before running any `docker` command.

**Logstash grok parse failures**
Check `docker logs logstash` for `_grokparsefailure_*` tags — these usually mean a log format differs slightly from what the bundled grok patterns expect (vendor-specific firewall/EDR formats vary). Adjust the relevant filter in `logstash/conf.d/1X-parse-*.conf`.

**No alerts appearing despite raw events landing**
Check that `correlator.py` is actually running and polling (see step 9's expected output), that the relevant rule's `threshold` in `correlation-engine/rules/*.yaml` is actually being met, and that the triggering entity isn't in `correlation-engine/config.yaml`'s `allowlist`.

## License

Add your preferred license here (e.g. MIT) before publishing.
