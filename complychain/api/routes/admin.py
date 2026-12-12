from typing import Any

"""Niche/admin diagnostic and tooling endpoints: sanctions status, compliance
checklist, rule validation, crypto benchmarking, and isolated model training."""

try:

    from fastapi import APIRouter, File, HTTPException, UploadFile
    from pydantic import BaseModel

    router = APIRouter(tags=["admin"])

    # -----------------------------------------------------------------
    # sanctions-status
    # -----------------------------------------------------------------

    @router.get("/sanctions-status")
    def sanctions_status() -> Any:
        import os

        from ...threat_scanner import GLBAScanner

        scanner = GLBAScanner()
        fincen_key = os.environ.get("COMPLYCHAIN_FINCEN_API_KEY")

        # sanctions_coverage() loads the lists before reporting. Reading
        # scanner._sanctions_status directly off a fresh instance returned the
        # constructor default ("fallback") no matter what the real state was —
        # which is why this panel disagreed with the sanctions_status a scan
        # reported for the same deployment.
        coverage = scanner.sanctions_coverage()
        sources = coverage["sources"]

        return {
            "sanctions_cache_status": coverage["status"],
            # Previously hardcoded True for all three, so the panel claimed every
            # list was configured even while the loader was logging that one was
            # unreachable. None = not attempted, False = attempted and fell back
            # to static data.
            "ofac_live": sources.get("ofac"),
            "unsc_live": sources.get("unsc"),
            "uk_live": sources.get("uk"),
            "fincen_live": sources.get("fincen"),
            "fincen_api_key_configured": bool(fincen_key),
        }

    # -----------------------------------------------------------------
    # compliance/show
    # -----------------------------------------------------------------

    _GLBA_SECTIONS = [
        ("§314.4(b)", "Risk Assessment", "glba_engine"),
        ("§314.4(c)(1)", "Access Controls", "threat_scanner"),
        ("§314.4(c)(2)", "Data Inventory", "—"),
        ("§314.4(c)(3)", "Data Encryption (FIPS 204)", "crypto_engine"),
        ("§314.4(c)(4)", "Secure Development Practices", "pyproject.toml"),
        ("§314.4(c)(5)", "Multi-Factor Authentication", "—"),
        ("§314.4(c)(6)", "Data Disposal", "—"),
        ("§314.4(c)(7)", "Change Management", "—"),
        ("§314.4(c)(8)", "Audit Trails & Activity Monitoring", "audit_system"),
        ("§314.4(d)", "Testing and Monitoring", "ml_engine"),
        ("§314.4(e)", "Employee Training", "—"),
        ("§314.4(f)", "Vendor Management", "—"),
        ("§314.4(h)", "Incident Response Plan", "audit_system"),
    ]

    @router.get("/compliance/show")
    def compliance_show() -> Any:
        from ...config import get_config

        config = get_config()
        return [
            {
                "section": section,
                "description": description,
                "module": module,
                "configured": bool(config.get(f"compliance.{section}", False)),
            }
            for section, description, module in _GLBA_SECTIONS
        ]

    # -----------------------------------------------------------------
    # rules/validate
    # -----------------------------------------------------------------

    class ValidateRulesRequest(BaseModel):
        yaml_content: str

    @router.post("/rules/validate")
    def validate_rules(req: ValidateRulesRequest) -> Any:
        import tempfile
        from pathlib import Path

        from ...rules import RuleEngine

        with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False) as f:
            f.write(req.yaml_content)
            tmp_path = Path(f.name)
        try:
            try:
                engine = RuleEngine.load(tmp_path)
            except Exception as exc:
                raise HTTPException(
                    status_code=400, detail=f"Could not parse YAML: {exc}"
                ) from exc
            errors = engine.validate()
            return {
                "valid": not errors,
                "rule_count": len(engine._rules),
                "errors": errors,
            }
        finally:
            tmp_path.unlink(missing_ok=True)

    # -----------------------------------------------------------------
    # benchmark
    # -----------------------------------------------------------------

    class BenchmarkRequest(BaseModel):
        samples: int = 100
        algorithm: str = "dilithium3"

    _MAX_BENCHMARK_SAMPLES = 500

    @router.post("/benchmark")
    def run_benchmark(req: BenchmarkRequest) -> Any:
        import time

        from ...crypto_engine import QuantumSafeSigner

        samples = min(max(req.samples, 1), _MAX_BENCHMARK_SAMPLES)
        signer = QuantumSafeSigner(algorithm=req.algorithm.upper())
        test_data = b"benchmark_test_data" * 1000

        # Shared with /sign and /keys/generate so the three cannot drift.
        algo_info = QuantumSafeSigner.describe_algorithm(req.algorithm)

        key_gen_times = []
        for _ in range(min(samples, 10)):
            start = time.time()
            signer.generate_keys()
            key_gen_times.append(time.time() - start)

        sign_times = []
        for _ in range(samples):
            start = time.time()
            signer.sign(test_data)
            sign_times.append(time.time() - start)

        return {
            **algo_info,
            "key_generation": {
                "avg_ms": (sum(key_gen_times) / len(key_gen_times)) * 1000,
                "samples": len(key_gen_times),
            },
            "signing": {
                "avg_ms": (sum(sign_times) / len(sign_times)) * 1000,
                "samples": len(sign_times),
            },
        }

    # -----------------------------------------------------------------
    # train-model
    # -----------------------------------------------------------------

    @router.post("/train-model/validate-source")
    async def validate_training_source(training_data: UploadFile = File(...)) -> Any:
        """
        Check training data before training on it (§314.4(b)).

        Training on malformed data produces a model that silently misclassifies,
        so this is worth running first rather than discovering it afterwards.
        """
        import json

        from ...threat_scanner import GLBAScanner

        try:
            samples = json.loads(await training_data.read())
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Invalid training_data JSON: {exc}"
            ) from exc
        if not isinstance(samples, list):
            raise HTTPException(
                status_code=400, detail="Training data must be a JSON array."
            )

        valid = GLBAScanner().validate_training_source(samples)
        return {
            "valid": bool(valid),
            "samples": len(samples),
            "required_keys": ["amount", "beneficiary", "sender"],
        }

    @router.post("/train-model")
    async def train_model(
        training_data: UploadFile = File(...),
        validation_data: UploadFile = File(None),
    ) -> Any:
        import json
        from datetime import datetime, timezone
        from pathlib import Path

        from ...detection.ml_engine import MLEngine

        try:
            train_json = json.loads(await training_data.read())
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Invalid training_data JSON: {exc}"
            ) from exc

        val_json = None
        if validation_data is not None:
            try:
                val_json = json.loads(await validation_data.read())
            except Exception as exc:
                raise HTTPException(
                    status_code=400, detail=f"Invalid validation_data JSON: {exc}"
                ) from exc

        ts = datetime.now(tz=timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
        # Was a bare relative Path("models"), which resolved against the process
        # working directory — the container's ephemeral layer — so every trained
        # model was discarded on restart. Honour COMPLYCHAIN_MODEL_PATH like the
        # rest of the package so it lands on the mounted volume.
        import os as _os

        model_root = Path(
            _os.environ.get("COMPLYCHAIN_MODEL_PATH", str(Path("models")))
        )
        model_path = model_root / f"trained_{ts}"

        try:
            engine = MLEngine(model_path=model_path)
            metrics = engine.train(train_json, val_json)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Training failed: {exc}"
            ) from exc

        return {"metrics": metrics, "model_path": str(model_path)}

except ImportError:
    pass
