"""
Rule storage and execution.

/rules/validate only ever parsed a YAML file and checked its syntax — you could
confirm a rule set was well-formed but never store it, run it, or see what it
would trigger. RuleEngine.evaluate() existed and was called by nothing.

The active rule set is persisted on the volume so it survives a restart, and
/scan evaluates against it, which is what makes RULE_TRIGGERED events fire.
"""

import logging
from dataclasses import asdict, is_dataclass
from typing import Any, Optional

logger = logging.getLogger(__name__)

_RULES_DOC = "rules.yaml.json"  # {"yaml": "<source>"} — the source is the record

try:

    from fastapi import APIRouter, HTTPException
    from pydantic import BaseModel

    from ...persistence import json_store

    router = APIRouter(prefix="/rules", tags=["rules"])

    class RuleSetRequest(BaseModel):
        yaml_content: str

    class EvaluateRequest(BaseModel):
        tx_data: dict[str, Any]
        # Evaluate ad-hoc YAML instead of the stored set, for trying a rule out
        # before committing to it.
        yaml_content: Optional[str] = None

    def _engine_from_yaml(yaml_content: str) -> Any:
        """Build a RuleEngine from YAML source via a temp file (RuleEngine.load takes a path)."""
        import tempfile
        from pathlib import Path

        from ...rules import RuleEngine

        with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False) as fh:
            fh.write(yaml_content)
            tmp = Path(fh.name)
        try:
            return RuleEngine.load(tmp)
        finally:
            tmp.unlink(missing_ok=True)

    def active_engine() -> Any:
        """
        The stored rule set, or None if none has been saved.

        Exported so /scan can evaluate without importing route internals.
        """
        doc = json_store.load(_RULES_DOC, None)
        if not doc or not doc.get("yaml"):
            return None
        try:
            return _engine_from_yaml(doc["yaml"])
        except Exception as exc:
            logger.warning("Stored rule set could not be loaded: %s", exc)
            return None

    def _serialise(result: Any) -> Any:
        # `not isinstance(..., type)` is needed as well: is_dataclass() is
        # true for a dataclass *class* too, and asdict() rejects the class.
        if is_dataclass(result) and not isinstance(result, type):
            return asdict(result)
        if hasattr(result, "to_dict"):
            return result.to_dict()
        return result

    @router.get("")
    def get_rules() -> Any:
        doc = json_store.load(_RULES_DOC, None)
        if not doc:
            return {"stored": False, "yaml_content": None, "rule_count": 0}
        engine = active_engine()
        rules = list(engine._rules) if engine else []
        return {
            "stored": True,
            "yaml_content": doc.get("yaml"),
            "rule_count": len(rules),
            "saved_at": doc.get("saved_at"),
            # risk_weight defaults to 0 and severity is metadata only, so a rule
            # written without a weight matches and contributes nothing to the
            # score. Name them rather than leave the caller to infer it from an
            # added_risk of 0.
            "zero_weight_rules": [r.name for r in rules if not r.risk_weight],
        }

    @router.put("")
    def put_rules(req: RuleSetRequest) -> Any:
        """Validate, then store. An invalid rule set is never persisted."""
        try:
            engine = _engine_from_yaml(req.yaml_content)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Could not parse YAML: {exc}"
            ) from exc

        errors = engine.validate()
        if errors:
            raise HTTPException(status_code=400, detail="; ".join(errors))

        from datetime import datetime, timezone

        json_store.save(
            _RULES_DOC,
            {
                "yaml": req.yaml_content,
                "saved_at": datetime.now(tz=timezone.utc).isoformat(),
            },
        )
        return {
            "stored": True,
            "rule_count": len(engine._rules),
            "zero_weight_rules": [r.name for r in engine._rules if not r.risk_weight],
        }

    @router.delete("")
    def delete_rules() -> Any:
        json_store.save(_RULES_DOC, None)
        return {"stored": False}

    @router.post("/evaluate")
    def evaluate(req: EvaluateRequest) -> Any:
        """Run a transaction against the stored rule set, or ad-hoc YAML."""
        if req.yaml_content:
            try:
                engine = _engine_from_yaml(req.yaml_content)
            except Exception as exc:
                raise HTTPException(
                    status_code=400, detail=f"Could not parse YAML: {exc}"
                ) from exc
        else:
            engine = active_engine()
            if engine is None:
                raise HTTPException(
                    status_code=400,
                    detail="No rule set stored. PUT /rules first, or supply yaml_content.",
                )

        try:
            result = engine.evaluate(req.tx_data)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Rule evaluation failed: {exc}"
            ) from exc

        return {"result": _serialise(result)}

except ImportError:
    pass
