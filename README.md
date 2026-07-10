# Simple SIEM

A lightweight Security Information and Event Management (SIEM) system written in Python. Collect logs, detect threats with rule-based alerts, and monitor everything from a web dashboard.

![Python](https://img.shields.io/badge/python-3.10+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

## Features

- **Log ingestion** — Parse syslog/SSH logs, accept events via REST API, or paste logs in the dashboard
- **Rule engine** — YAML-based detection rules for brute force, privilege escalation, suspicious keywords, and off-hours logins
- **Alert management** — View and acknowledge security alerts with severity levels
- **Web dashboard** — Dark-themed UI showing stats, events, and alerts
- **REST API** — Full API with auto-generated docs at `/docs`
- **SQLite storage** — No external database required

## Quick Start

```bash
# Clone the repo
git clone https://github.com/yourusername/simple-siem.git
cd simple-siem

# Create virtual environment
python3 -m venv venv
source venv/bin/activate   # Linux/macOS
# venv\Scripts\activate    # Windows

# Install dependencies
pip install -r requirements.txt

# Run the SIEM
python main.py
```

Open **http://127.0.0.1:8080** in your browser. Sample logs are ingested automatically on startup.

## Usage

### Web Dashboard

The dashboard at `/` shows:
- Event and alert statistics
- Open alerts with acknowledge buttons
- Recent security events
- A log ingestion form (paste raw log lines)

### REST API

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/events` | GET | List recent events |
| `/api/events` | POST | Submit a structured event (JSON) |
| `/api/logs` | POST | Ingest a single log line |
| `/api/logs/bulk` | POST | Ingest multiple log lines |
| `/api/alerts` | GET | List alerts |
| `/api/alerts/{id}/acknowledge` | POST | Acknowledge an alert |
| `/api/stats` | GET | Dashboard statistics |
| `/docs` | GET | Interactive API documentation |

**Submit an event:**

```bash
curl -X POST http://127.0.0.1:8080/api/events \
  -H "Content-Type: application/json" \
  -d '{
    "source": "firewall",
    "event_type": "blocked_connection",
    "severity": "medium",
    "message": "Blocked connection from 203.0.113.45",
    "source_ip": "203.0.113.45"
  }'
```

**Ingest a log line:**

```bash
curl -X POST http://127.0.0.1:8080/api/logs \
  -H "Content-Type: application/json" \
  -d '{
    "log_line": "Jul  8 10:05:17 server sshd[4601]: Failed password for root from 203.0.113.45 port 48921 ssh2"
  }'
```

### Generate Test Logs

```bash
python scripts/generate_sample_logs.py sample_logs/auth.log
```

Then restart the SIEM or use the dashboard to ingest the new lines.

## Detection Rules

Rules live in `rules/default_rules.yaml`:

| Rule | Severity | Trigger |
|------|----------|---------|
| `brute_force_ssh` | High | 5+ failed SSH logins from same IP in 5 minutes |
| `privilege_escalation` | Medium | Sudo command execution detected |
| `suspicious_keywords` | High | Log contains attack patterns (sql injection, reverse shell, etc.) |
| `off_hours_login` | Medium | Successful login before 6am or after 10pm UTC |

Add your own rules by editing the YAML file and restarting.

## Project Structure

```
simple-siem/
├── main.py                 # Entry point
├── requirements.txt
├── siem/
│   ├── api.py              # FastAPI routes & dashboard
│   ├── collector.py        # Log file tailing & ingestion
│   ├── config.py           # Configuration
│   ├── database.py         # SQLite storage
│   ├── parser.py           # Log line parsing
│   └── rules.py            # Detection rule engine
├── rules/
│   └── default_rules.yaml
├── templates/
│   └── dashboard.html
├── static/
│   └── style.css
├── sample_logs/
│   └── auth.log
└── scripts/
    └── generate_sample_logs.py
```

## Configuration

Edit `siem/config.py` to change:

- `HOST` / `PORT` — Server bind address (default: `127.0.0.1:8080`)
- `BRUTE_FORCE_THRESHOLD` — Failed logins before alert (default: 5)
- `BRUTE_FORCE_WINDOW_SECONDS` — Time window for brute force (default: 300)

Or pass CLI flags:

```bash
python main.py --host 0.0.0.0 --port 9000
```

## License

MIT License — feel free to use, modify, and share.
