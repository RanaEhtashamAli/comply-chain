"""
Outbound integrations: SIEM export and event delivery.

Events were already being emitted from nine call sites — scanning, rules, key
rotation, SAR generation, evidence export and monitoring — but nothing could
register a consumer, so every emission was discarded. Wired up and firing into
nothing is the same shape as the audit chain that recorded nothing.

Subscriber configuration is persisted on the volume and re-attached to the bus
on startup, so a restart does not silently unsubscribe every consumer.
"""

import logging
import threading
from typing import Any, Optional

logger = logging.getLogger(__name__)

_SUBSCRIBERS_DOC = "event_subscribers.json"

try:

    from fastapi import APIRouter, HTTPException
    from fastapi.responses import Response
    from pydantic import BaseModel

    from ...persistence import json_store

    router = APIRouter(tags=["integrations"])

    _emitters: dict[str, Any] = {}
    _lock = threading.Lock()

    # -----------------------------------------------------------------
    # Event subscribers
    # -----------------------------------------------------------------

    def _config() -> dict[str, Any]:
        cfg: dict[str, Any] = json_store.load(
            _SUBSCRIBERS_DOC,
            {"webhook_urls": [], "webhook_secret": None, "slack_webhook_url": None},
        )
        return cfg

    def _rebuild_emitters() -> dict[str, Any]:
        """
        Tear down and re-attach emitters to match stored configuration.

        Emitters subscribe to the bus on start() and hold a worker thread, so
        the old ones must be stopped or events would be delivered twice.
        """
        from ...events import default_bus
        from ...events.slack import SlackEmitter
        from ...events.webhook import WebhookEmitter

        cfg = _config()
        with _lock:
            for key in ("webhook", "slack"):
                existing = _emitters.pop(key, None)
                if existing is not None:
                    try:
                        existing.stop()
                    except Exception:
                        pass

            if cfg.get("webhook_urls"):
                emitter = WebhookEmitter(
                    urls=list(cfg["webhook_urls"]),
                    secret=cfg.get("webhook_secret"),
                    bus=default_bus,
                )
                emitter.start()
                _emitters["webhook"] = emitter

            if cfg.get("slack_webhook_url"):
                # A separate name: this is a SlackEmitter, not the
                # WebhookEmitter above, and reusing one variable for both
                # made the second assignment a type error.
                slack_emitter = SlackEmitter(
                    webhook_url=cfg["slack_webhook_url"], bus=default_bus
                )
                slack_emitter.start()
                _emitters["slack"] = slack_emitter

        return cfg

    def ensure_emitters_started() -> None:
        """Attach persisted subscribers. Called once on first request."""
        if _emitters:
            return
        cfg = _config()
        if cfg.get("webhook_urls") or cfg.get("slack_webhook_url"):
            try:
                _rebuild_emitters()
            except Exception as exc:
                logger.warning("Could not start event emitters: %s", exc)

    class SubscribersRequest(BaseModel):
        webhook_urls: list[str] = []
        # HMAC-SHA256 signing secret for webhook deliveries.
        webhook_secret: Optional[str] = None
        slack_webhook_url: Optional[str] = None

    def _redact(cfg: dict[str, Any]) -> dict[str, Any]:
        """Never echo secrets back; a configuration read should not leak them."""
        return {
            "webhook_urls": cfg.get("webhook_urls", []),
            "webhook_secret_set": bool(cfg.get("webhook_secret")),
            "slack_webhook_configured": bool(cfg.get("slack_webhook_url")),
            "active_emitters": sorted(_emitters.keys()),
        }

    @router.get("/events/subscribers")
    def get_subscribers() -> Any:
        ensure_emitters_started()
        return _redact(_config())

    @router.put("/events/subscribers")
    def put_subscribers(req: SubscribersRequest) -> Any:
        json_store.save(
            _SUBSCRIBERS_DOC,
            {
                "webhook_urls": req.webhook_urls,
                "webhook_secret": req.webhook_secret,
                "slack_webhook_url": req.slack_webhook_url,
            },
        )
        try:
            _rebuild_emitters()
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Could not start emitters: {exc}"
            ) from exc
        return _redact(_config())

    @router.delete("/events/subscribers")
    def delete_subscribers() -> Any:
        json_store.save(
            _SUBSCRIBERS_DOC,
            {"webhook_urls": [], "webhook_secret": None, "slack_webhook_url": None},
        )
        _rebuild_emitters()
        return _redact(_config())

    @router.get("/events/bus")
    def bus_state() -> Any:
        """
        Subscriber counts per event type — the answer to "is anything actually
        listening?", which was previously unknowable from outside the process.
        """
        from ...events import default_bus
        from ...events.bus import EventBus
        from ...events.types import EventType

        ensure_emitters_started()
        if not isinstance(default_bus, EventBus):
            raise HTTPException(status_code=500, detail="Event bus is not an EventBus.")
        counts = {et.value: len(default_bus._handlers.get(et, [])) for et in EventType}
        return {
            "subscribers_by_event_type": counts,
            "total_subscribers": sum(counts.values()),
            "active_emitters": sorted(_emitters.keys()),
        }

    @router.get("/events/types")
    def event_types() -> Any:
        from ...events.types import EventType

        return {"event_types": [e.value for e in EventType]}

    class TestEventRequest(BaseModel):
        event_type: str = "threat_detected"
        payload: dict[str, Any] = {}

    @router.post("/events/test")
    def emit_test_event(req: TestEventRequest) -> Any:
        """
        Emit an event so a newly registered subscriber can be confirmed end to
        end, rather than waiting for real traffic to prove the wiring.
        """
        ensure_emitters_started()
        from ...events import Event, default_bus
        from ...events.types import EventType

        try:
            event_type = EventType(req.event_type)
        except ValueError as exc2:
            raise HTTPException(
                status_code=400,
                detail=f"Unknown event type '{req.event_type}'. See GET /events/types.",
            ) from exc2
        delivered = default_bus.emit(Event(event_type, {**req.payload, "test": True}))
        return {"emitted": req.event_type, "handlers_invoked": delivered}

    # -----------------------------------------------------------------
    # SIEM export
    # -----------------------------------------------------------------

    _FORMATS = {"json", "cef", "leef"}

    class SiemScanRequest(BaseModel):
        scan_result: dict[str, Any]
        fmt: str = "cef"

    class SiemSyslogRequest(BaseModel):
        host: str
        port: int = 514
        protocol: str = "udp"

    def _check_fmt(fmt: str) -> str:
        if fmt.lower() not in _FORMATS:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported format '{fmt}'. Use one of: {', '.join(sorted(_FORMATS))}.",
            )
        return fmt.lower()

    @router.get("/siem/formats")
    def siem_formats() -> Any:
        return {"formats": sorted(_FORMATS)}

    @router.post("/siem/export/scan")
    def siem_export_scan(req: SiemScanRequest) -> Any:
        from ...export.siem import SIEMExporter

        fmt = _check_fmt(req.fmt)
        try:
            payload = SIEMExporter().export_scan_result(req.scan_result, fmt=fmt)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"SIEM export failed: {exc}"
            ) from exc
        return Response(content=payload, media_type="text/plain")

    class SiemAssessmentRequest(BaseModel):
        institution_name: str = "ComplyChain Institution"
        regulation: str = "glba"
        fmt: str = "cef"

    @router.post("/siem/export/assessment")
    def siem_export_assessment(req: SiemAssessmentRequest) -> Any:
        from ...export.siem import SIEMExporter
        from ...regulations import InstitutionProfile, default_registry

        fmt = _check_fmt(req.fmt)
        regulation = default_registry.get(req.regulation)
        if regulation is None:
            raise HTTPException(
                status_code=400, detail=f"Unknown regulation '{req.regulation}'."
            )
        report = regulation.assess(InstitutionProfile(name=req.institution_name))
        try:
            payload = SIEMExporter().export_assessment(report, fmt=fmt)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"SIEM export failed: {exc}"
            ) from exc
        return Response(content=payload, media_type="text/plain")

    class SiemEventRequest(BaseModel):
        event_type: str = "threat_detected"
        payload: dict[str, Any] = {}
        fmt: str = "cef"

    @router.post("/siem/export/event")
    def siem_export_event(req: SiemEventRequest) -> Any:
        """Render a single event in SIEM format, without emitting it to subscribers."""
        from ...events import Event
        from ...events.types import EventType
        from ...export.siem import SIEMExporter

        fmt = _check_fmt(req.fmt)
        try:
            event_type = EventType(req.event_type)
        except ValueError as exc3:
            raise HTTPException(
                status_code=400,
                detail=f"Unknown event type '{req.event_type}'. See GET /events/types.",
            ) from exc3
        try:
            payload = SIEMExporter().export_event(
                Event(event_type, req.payload), fmt=fmt
            )
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"SIEM export failed: {exc}"
            ) from exc
        return Response(content=payload, media_type="text/plain")

    @router.post("/siem/syslog")
    def siem_syslog(req: SiemSyslogRequest) -> Any:
        """Attach a syslog handler so future events stream to a SIEM collector."""
        from ...export.siem import SIEMExporter

        if req.protocol.lower() not in ("udp", "tcp"):
            raise HTTPException(status_code=400, detail="protocol must be udp or tcp.")
        try:
            SIEMExporter().stream_to_syslog(
                req.host, port=req.port, protocol=req.protocol.lower()
            )
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Could not attach syslog handler: {exc}"
            ) from exc
        return {
            "ok": True,
            "host": req.host,
            "port": req.port,
            "protocol": req.protocol.lower(),
        }

except ImportError:
    pass
