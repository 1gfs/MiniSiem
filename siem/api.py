from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from siem import config
from siem.collector import LogCollector, ingest_text_logs
from siem.database import (
    acknowledge_alert,
    get_alerts,
    get_events,
    get_stats,
    init_db,
    insert_event,
)
from siem.parser import parse_json_event, parse_log_line
from siem.rules import evaluate_rules

app = FastAPI(
    title="Simple SIEM",
    description="A lightweight Security Information and Event Management system",
    version="1.0.0",
)

templates = Jinja2Templates(directory=str(config.TEMPLATES_DIR))
if config.STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(config.STATIC_DIR)), name="static")

_collectors: list[LogCollector] = []


class EventPayload(BaseModel):
    source: str = "api"
    event_type: str = "generic"
    severity: str = "info"
    message: str
    source_ip: str | None = None
    username: str | None = None
    timestamp: str | None = None
    raw_log: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class LogPayload(BaseModel):
    source: str = "api"
    log_line: str


@app.on_event("startup")
def startup() -> None:
    init_db()
    sample_log = config.BASE_DIR / "sample_logs" / "auth.log"
    if sample_log.exists():
        collector = LogCollector(sample_log, source="sample_auth")
        collector.ingest_file()
        collector.start()
        _collectors.append(collector)


@app.on_event("shutdown")
def shutdown() -> None:
    for collector in _collectors:
        collector.stop()


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "stats": get_stats(),
            "events": get_events(limit=50),
            "alerts": get_alerts(limit=30),
        },
    )


@app.get("/api/stats")
async def api_stats():
    return get_stats()


@app.get("/api/events")
async def api_events(limit: int = 100, event_type: str | None = None):
    return get_events(limit=limit, event_type=event_type)


@app.get("/api/alerts")
async def api_alerts(limit: int = 50, status: str | None = None):
    return get_alerts(limit=limit, status=status)


@app.post("/api/events")
async def api_create_event(payload: EventPayload):
    event = parse_json_event(payload.model_dump())
    event_id = insert_event(event)
    alerts = evaluate_rules(event, event_id)
    return {"event_id": event_id, "alerts_created": len(alerts), "alerts": alerts}


@app.post("/api/logs")
async def api_ingest_log(payload: LogPayload):
    event = parse_log_line(payload.log_line, source=payload.source)
    if not event:
        return JSONResponse({"error": "Could not parse log line"}, status_code=400)
    event_id = insert_event(event)
    alerts = evaluate_rules(event, event_id)
    return {"event_id": event_id, "event": event, "alerts_created": len(alerts)}


@app.post("/api/logs/bulk")
async def api_ingest_bulk(source: str = Form("api"), logs: str = Form(...)):
    count = ingest_text_logs(logs, source=source)
    return {"ingested": count}


@app.post("/api/alerts/{alert_id}/acknowledge")
async def api_acknowledge_alert(alert_id: int):
    if acknowledge_alert(alert_id):
        return {"status": "acknowledged", "alert_id": alert_id}
    return JSONResponse({"error": "Alert not found or already acknowledged"}, status_code=404)


@app.post("/api/ingest-file")
async def api_ingest_file(filepath: str):
    path = Path(filepath)
    if not path.exists():
        return JSONResponse({"error": f"File not found: {filepath}"}, status_code=404)
    collector = LogCollector(path, source=path.name)
    count = collector.ingest_file()
    return {"ingested": count, "file": str(path)}
