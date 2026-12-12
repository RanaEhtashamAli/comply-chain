"""
Velocity, drift and ensemble detection.

All three detectors existed, were exported from the package, and were referenced
by nothing — not the scanner, not the API. MLEngine even carries
enable_velocity/enable_drift_detection/enable_ensemble methods that nothing
called. This wires them to the scan path and exposes their state.

Persistence, because a detector that forgets is worse than no detector — it
reports "nothing suspicious" with the same confidence whether it has seen ten
thousand transactions or none:

- Velocity rehydrates from the AML edge store. Its state is (entity, amount,
  timestamp) triples, which is exactly what that store already records, so this
  needs no second copy of the same data.
- Drift observes risk scores, which nothing else keeps, so it gets a small
  JSONL of its own.
- Ensemble is a fitted sklearn model; the fitted state is persisted by MLEngine
  under COMPLYCHAIN_MODEL_PATH, already on the volume.
"""

import logging
import threading
import time
from typing import Any, Optional

logger = logging.getLogger(__name__)

_DRIFT_DOC = "drift_scores.json"

try:

    from fastapi import APIRouter, HTTPException
    from pydantic import BaseModel

    from ...persistence import aml_store, json_store

    router = APIRouter(prefix="/detection", tags=["detection"])

    # Annotated: inferred from the None these were typed None, which made
    # every "is not None" fast path below unreachable.
    _velocity: Any = None
    _drift: Any = None
    _lock = threading.Lock()

    def _get_velocity() -> Any:
        """Velocity detector, replayed from the AML edge store on first use."""
        global _velocity
        # Read into a local for the unlocked fast path. Checking the global
        # directly narrowed it to None for the rest of the function, which
        # made the second check -- the one that catches another thread
        # having built it while we waited for the lock -- look like dead
        # code. Double-checked locking is the point, so the read moves
        # rather than the check.
        cached = _velocity
        if cached is not None:
            return cached
        with _lock:
            if _velocity is not None:
                return _velocity
            from ...detection.velocity import VelocityDetector

            detector = VelocityDetector()
            replayed = 0
            for row in aml_store.load_edges(
                window_seconds=(
                    detector._window_seconds
                    if hasattr(detector, "_window_seconds")
                    else None
                )
            ):
                try:
                    detector.observe(
                        row["originator"],
                        float(row["amount"]),
                        timestamp=row["timestamp"],
                    )
                    replayed += 1
                except Exception:
                    continue
            logger.info(
                "Velocity detector rehydrated from %d persisted transaction(s)",
                replayed,
            )
            _velocity = detector
            return _velocity

    def _get_drift() -> Any:
        """Drift detector, replayed from its persisted score history."""
        global _drift
        # Read into a local for the unlocked fast path. Checking the global
        # directly narrowed it to None for the rest of the function, which
        # made the second check -- the one that catches another thread
        # having built it while we waited for the lock -- look like dead
        # code. Double-checked locking is the point, so the read moves
        # rather than the check.
        cached = _drift
        if cached is not None:
            return cached
        with _lock:
            if _drift is not None:
                return _drift
            from ...detection.drift import DriftDetector

            detector = DriftDetector()
            for score in json_store.load(_DRIFT_DOC, []):
                try:
                    detector.observe(float(score))
                except Exception:
                    continue
            _drift = detector
            return _drift

    def observe_scan(tx_data: dict[str, Any], result: dict[str, Any]) -> None:
        """
        Feed a scan to the velocity and drift detectors.

        Exported for /scan. Best-effort: detection must never fail a scan.
        """
        try:
            entity = tx_data.get("originator") or tx_data.get("sender") or "unknown"
            amount = float(tx_data.get("amount", 0) or 0)
            _get_velocity().observe(entity, amount, timestamp=tx_data.get("timestamp"))
        except Exception as exc:
            logger.warning("Velocity observation failed: %s", exc)

        try:
            score = float(result.get("risk_score", 0) or 0)
            drift = _get_drift()
            drift.observe(score)
            # Keep a bounded history: enough to rebuild the detector's window,
            # not an unbounded log of every score ever seen.
            history = json_store.load(_DRIFT_DOC, [])
            history.append(score)
            json_store.save(_DRIFT_DOC, history[-1000:])
        except Exception as exc:
            logger.warning("Drift observation failed: %s", exc)

    # -----------------------------------------------------------------

    class ObserveRequest(BaseModel):
        entity_id: str
        amount: float
        timestamp: Optional[float] = None

    @router.get("/velocity/{entity_id}")
    def velocity_for(entity_id: str) -> Any:
        d = _get_velocity()
        return {
            "entity_id": entity_id,
            "score": d.score(entity_id),
            "suspicious": d.is_suspicious(entity_id),
            "summary": d.summary(entity_id),
        }

    @router.post("/velocity/observe")
    def velocity_observe(req: ObserveRequest) -> Any:
        d = _get_velocity()
        d.observe(req.entity_id, req.amount, timestamp=req.timestamp or time.time())
        return {
            "entity_id": req.entity_id,
            "score": d.score(req.entity_id),
            "suspicious": d.is_suspicious(req.entity_id),
        }

    @router.delete("/velocity/{entity_id}")
    def velocity_reset(entity_id: str) -> Any:
        _get_velocity().reset(entity_id)
        return {"ok": True, "entity_id": entity_id}

    @router.get("/drift")
    def drift_status() -> Any:
        d = _get_drift()
        return {
            "drift_detected": d.drift_detected,
            "observations": d.n_seen,
            "summary": d.summary(),
        }

    @router.delete("/drift")
    def drift_reset() -> Any:
        global _drift
        with _lock:
            _get_drift().reset()
            json_store.save(_DRIFT_DOC, [])
            _drift = None
        return {"ok": True}

    class EnsembleFitRequest(BaseModel):
        transactions: list[dict[str, Any]]
        contamination: float = 0.1

    class EnsemblePredictRequest(BaseModel):
        tx_data: dict[str, Any]

    @router.post("/ensemble/fit")
    def ensemble_fit(req: EnsembleFitRequest) -> Any:
        """
        Fit the ensemble (isolation forest + LOF + z-score) on supplied
        transactions, using MLEngine's feature extractor so the feature space
        matches what the scanner uses.
        """
        if not req.transactions:
            raise HTTPException(status_code=400, detail="No transactions supplied.")
        from ...detection.ensemble import EnsembleDetector
        from ...detection.ml_engine import MLEngine

        engine = MLEngine()
        try:
            detector = EnsembleDetector(contamination=req.contamination)
            detector.fit_from_transactions(req.transactions, engine._extract_features)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Ensemble fit failed: {exc}"
            ) from exc

        _ENSEMBLE["detector"] = detector
        return {"fitted": detector.is_fitted, "samples": len(req.transactions)}

    _ENSEMBLE: dict[str, Any] = {"detector": None}

    @router.post("/ensemble/predict")
    def ensemble_predict(req: EnsemblePredictRequest) -> Any:
        detector = _ENSEMBLE.get("detector")
        if detector is None or not detector.is_fitted:
            raise HTTPException(
                status_code=400,
                detail="Ensemble is not fitted. POST /detection/ensemble/fit first.",
            )
        from ...detection.ml_engine import MLEngine

        features = MLEngine()._extract_features(req.tx_data)
        anomalous, score = detector.predict(features)
        return {"anomalous": bool(anomalous), "score": float(score)}

    @router.get("/model-info")
    def model_info() -> Any:
        """Metadata for the persisted anomaly model — path, trained state, features."""
        from ...detection.ml_engine import MLEngine

        return MLEngine().get_model_info()

    @router.get("/ensemble")
    def ensemble_status() -> Any:
        detector = _ENSEMBLE.get("detector")
        return {"fitted": bool(detector is not None and detector.is_fitted)}

except ImportError:
    pass
