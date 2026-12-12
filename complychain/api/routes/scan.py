"""Transaction scan endpoints."""

import logging
from typing import Any

logger = logging.getLogger(__name__)

try:
    from fastapi import APIRouter, HTTPException

    from ..schemas import ScanRequest

    router = APIRouter(prefix="/scan", tags=["scan"])

    def _audit_scan(tx_data: dict, result: dict) -> None:
        """
        Append the scan to the Merkle-chained audit log (§314.4(c)(8)).

        Scanning was previously not recorded anywhere — log_transaction() was
        only ever called by the data-disposal, vendor-management and
        change-management modules — so the Audit page's chain stayed empty no
        matter how much traffic was scanned.

        Only a summary is written, plus a SHA-256 over the canonical full
        transaction. That preserves tamper-evidence over the exact input that
        was scanned without copying raw account identifiers into a plaintext
        chain file, which would work against the rule this log exists to
        satisfy.

        Best-effort: an audit-logging failure must never fail the caller's scan.
        """
        try:
            import hashlib
            import json

            from ...audit_system import GLBAAuditor

            GLBAAuditor().log_transaction(
                tx_data={
                    "event": "transaction_scan",
                    "amount": tx_data.get("amount"),
                    "currency": tx_data.get("currency"),
                    "risk_score": result.get("risk_score"),
                    "threat_flags": result.get("threat_flags", []),
                    "tx_sha256": hashlib.sha256(
                        json.dumps(tx_data, sort_keys=True, default=str).encode()
                    ).hexdigest(),
                },
                signature=b"scan_event",
            )
        except Exception as exc:
            logger.warning("Could not log scan to audit chain: %s", exc)

    def _observe_detectors(tx_data: dict, result: dict) -> None:
        """Feed velocity and drift. Best-effort: detection must not fail a scan."""
        try:
            from .detection import observe_scan

            observe_scan(tx_data, result)
        except Exception as exc:
            logger.warning("Detector observation failed: %s", exc)

    def _apply_rules(tx_data: dict) -> dict:
        """
        Evaluate the stored rule set, if one exists. This is what makes
        RULE_TRIGGERED events fire for real traffic rather than only when
        someone calls /rules/evaluate by hand.
        """
        try:
            from .rules import active_engine

            engine = active_engine()
            if engine is None:
                return {}
            from dataclasses import asdict, is_dataclass

            outcome = engine.evaluate(tx_data)
            serialisable = is_dataclass(outcome) and not isinstance(outcome, type)
            return {"rules": asdict(outcome) if serialisable else outcome}
        except Exception as exc:
            logger.warning("Rule evaluation failed: %s", exc)
            return {}

    def _feed_aml_graph(tx_data: dict) -> None:
        """
        Add the scanned transaction to the cross-transaction AML graph.

        Structuring, layering and fan-out are only visible across transactions,
        so the graph has to see ordinary scan traffic — analysing a batch in
        isolation would miss exactly the patterns it exists to find.
        Best-effort: never fail a scan over it.
        """
        try:
            from .aml import record_transaction

            record_transaction(tx_data)
        except Exception as exc:
            logger.warning("Could not add scan to AML graph: %s", exc)

    @router.post("/fincen-check")
    def fincen_check(req: ScanRequest) -> Any:
        """
        GLBAScanner.check_fincen_compliance on its own — CTR/SAR/wire-monitoring
        determinations without running the full scan pipeline.
        """
        from ...threat_scanner import GLBAScanner

        try:
            return GLBAScanner().check_fincen_compliance(req.tx_data)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"FinCEN check failed: {exc}"
            ) from exc

    @router.post("")
    def scan(req: ScanRequest) -> Any:
        from ...threat_scanner import GLBAScanner

        result = GLBAScanner().scan(req.tx_data)
        _audit_scan(req.tx_data, result)
        _feed_aml_graph(req.tx_data)
        _observe_detectors(req.tx_data, result)
        return {**result, **_apply_rules(req.tx_data)}

    @router.post("/explain")
    def scan_explain(req: ScanRequest) -> Any:
        from ...reporting import ExplanationEngine
        from ...threat_scanner import GLBAScanner

        result = GLBAScanner().scan(req.tx_data)
        _audit_scan(req.tx_data, result)
        _feed_aml_graph(req.tx_data)
        _observe_detectors(req.tx_data, result)
        explanation = ExplanationEngine().explain(result, req.tx_data)
        return {
            **result,
            **_apply_rules(req.tx_data),
            "explanation": explanation.to_dict(),
        }

except ImportError:
    pass
