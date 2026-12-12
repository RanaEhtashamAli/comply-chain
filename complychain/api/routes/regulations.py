"""Regulation assessment endpoints."""

import logging
from typing import Any

logger = logging.getLogger(__name__)

try:
    from fastapi import APIRouter, HTTPException

    from ..schemas import AssessRequest

    router = APIRouter(prefix="/regulations", tags=["regulations"])

    @router.get("")
    def list_regulations() -> Any:
        from ...regulations import default_registry

        return [r.regulation_id for r in default_registry.list_all()]

    @router.post("/applicable")
    def applicable(req: AssessRequest) -> Any:
        """
        Which regulations apply to a profile, without running a full assessment.
        Cheaper than /assess when the question is only about scope.
        """
        from ...regulations import InstitutionProfile, default_registry

        profile = InstitutionProfile(
            name=req.name,
            jurisdiction=req.jurisdiction,
            entity_type=req.entity_type,
            processes_card_payments=req.processes_card_payments,
            eu_nexus=req.eu_nexus,
            employee_count=req.employee_count,
            hipaa_covered_entity=req.hipaa_covered_entity,
        )
        applicable_regs = default_registry.list_applicable(profile)
        return {
            "applicable": [
                {"regulation_id": r.regulation_id, "regulation_name": r.regulation_name}
                for r in applicable_regs
            ]
        }

    @router.post("/assess")
    def assess(req: AssessRequest) -> Any:
        from ...regulations import InstitutionProfile, default_registry

        profile = InstitutionProfile(
            name=req.name,
            jurisdiction=req.jurisdiction,
            entity_type=req.entity_type,
            processes_card_payments=req.processes_card_payments,
            eu_nexus=req.eu_nexus,
            employee_count=req.employee_count,
            hipaa_covered_entity=req.hipaa_covered_entity,
        )
        reports = default_registry.assess_all(profile)

        # Persist the run so /history and /diff have something to read. The CLI
        # does this at cli.py:755; without it here, every assessment made through
        # the API is computed, returned and discarded, leaving the UI's history
        # and diff panels permanently empty. Storage problems must not fail the
        # assessment the caller asked for, so this is best-effort.
        try:
            import uuid

            from ...persistence import AssessmentStore

            store = AssessmentStore()
            run_id = str(uuid.uuid4())
            for report in reports.values():
                store.save(report, run_id=run_id)
        except Exception as exc:
            logger.warning("Could not persist assessment run: %s", exc)

        return {
            reg_id: (report.to_dict() if hasattr(report, "to_dict") else {})
            for reg_id, report in reports.items()
        }

    @router.get("/{regulation_id}/history")
    def history(regulation_id: str, days: int = 30) -> Any:
        from ...persistence import AssessmentStore

        store = AssessmentStore()
        return store.query(regulation_id=regulation_id, days=days)

    @router.get("/{regulation_id}/trend")
    def trend(regulation_id: str, days: int = 30) -> Any:
        """
        Risk score over time. AssessmentStore.risk_trend() existed and was
        called from nowhere; /history returned raw rows and nothing served a
        trend.
        """
        from ...persistence import AssessmentStore

        store = AssessmentStore()
        points = store.risk_trend(regulation_id, days=days)
        latest = store.latest(regulation_id)
        previous = store.previous(regulation_id)
        return {
            "regulation_id": regulation_id,
            "days": days,
            "points": [
                {"assessed_at": ts, "risk_score": score} for ts, score in points
            ],
            "latest_risk": latest.risk_score if latest else None,
            "previous_risk": previous.risk_score if previous else None,
        }

    @router.get("/{regulation_id}/diff")
    def diff(regulation_id: str) -> Any:
        from ...persistence import AssessmentStore

        store = AssessmentStore()
        d = store.diff(regulation_id)
        if d is None:
            raise HTTPException(
                status_code=404, detail="No previous assessments found for diff."
            )
        return {
            "risk_delta": d.risk_delta,
            "status_changed": d.status_changed,
            "control_diffs": [
                {
                    "control_id": c.control_id,
                    "changed": c.changed,
                    "old_status": c.old_status,
                    "new_status": c.new_status,
                }
                for c in d.control_diffs
            ],
        }

except ImportError:
    pass
