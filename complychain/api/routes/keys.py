"""Institutional signing key management and rotation endpoints."""

from typing import Any, Optional

try:

    from fastapi import APIRouter, HTTPException
    from fastapi.responses import Response
    from pydantic import BaseModel

    keys_router = APIRouter(prefix="/keys", tags=["keys"])
    key_rotation_router = APIRouter(prefix="/key-rotation", tags=["key-rotation"])

    class ImportKeyRequest(BaseModel):
        private_key_pem: str
        public_key_pem: str

    def _key_dir() -> Any:
        import os
        from pathlib import Path

        from ...crypto_engine import DEFAULT_KEY_DIR

        return Path(os.environ.get("COMPLYCHAIN_KEY_DIR", str(DEFAULT_KEY_DIR)))

    def _current_public_key_pem() -> Optional[str]:
        key_dir = _key_dir()
        if not key_dir.exists():
            return None
        pub_path = next(key_dir.glob("public_key_*.pem"), None)
        return pub_path.read_text() if pub_path else None

    @keys_router.get("/public")
    def get_public_key() -> Any:
        pem = _current_public_key_pem()
        if pem is None:
            raise HTTPException(
                status_code=404,
                detail="No institutional key found — sign something first or generate one.",
            )
        return Response(content=pem, media_type="application/x-pem-file")

    @keys_router.get("/algorithms")
    def available_algorithms() -> Any:
        """
        What this build can actually do. The UI dropdowns previously listed
        algorithms as static strings, which is how RSA timings ended up labelled
        "dilithium3".
        """
        from ...crypto_engine import OQS_AVAILABLE, QuantumSafeSigner

        # get_available_algorithms() reports what liboqs exposes in principle
        # (it lists falcon variants whenever liboqs is present). This image is
        # built with OQS_MINIMAL_BUILD=SIG_ml_dsa_65, so some of those resolve to
        # RSA in practice. Reconcile the two rather than publishing a list the
        # deployment cannot honour.
        claimed = QuantumSafeSigner().get_available_algorithms()
        resolved = []
        for name in claimed:
            info = QuantumSafeSigner.describe_algorithm(name)
            resolved.append(
                {
                    "name": name,
                    "effective_algorithm": info["effective_algorithm"],
                    "usable_as_requested": not info["fallback_active"],
                }
            )
        usable = [r["name"] for r in resolved if r["usable_as_requested"]]
        return {
            "algorithms": resolved,
            "usable": usable,
            "default": "ML-DSA-65" if OQS_AVAILABLE else "RSA-4096",
            "post_quantum_available": OQS_AVAILABLE,
        }

    @keys_router.post("/generate")
    def generate_key(algorithm: Optional[str] = None) -> Any:
        from ...key_management import KeyRotationManager

        result = KeyRotationManager().generate(algorithm=algorithm)
        if not result.ok:
            raise HTTPException(
                status_code=500,
                detail="; ".join(result.findings) or "Key generation failed.",
            )
        return {
            "ok": True,
            "algorithm": result.rotation_manifest.get("new_algorithm"),
            "public_key": _current_public_key_pem(),
        }

    @keys_router.post("/import")
    def import_key(req: ImportKeyRequest) -> Any:
        from ...key_management import KeyRotationManager

        result = KeyRotationManager().import_key(
            req.private_key_pem, req.public_key_pem
        )
        if not result.ok:
            raise HTTPException(
                status_code=400,
                detail="; ".join(result.findings) or "Key import failed.",
            )
        return {
            "ok": True,
            "algorithm": result.rotation_manifest.get("new_algorithm"),
            "public_key": _current_public_key_pem(),
        }

    @key_rotation_router.get("/check")
    def check_rotation() -> Any:
        from ...verification import KeyVerifier

        return KeyVerifier().verify().to_dict()

    @key_rotation_router.post("/rotate")
    def rotate_key() -> Any:
        from ...key_management import KeyRotationManager

        result = KeyRotationManager().rotate()
        return {
            "ok": result.ok,
            "old_key_archived": (
                str(result.old_key_archived) if result.old_key_archived else None
            ),
            "new_key_dir": str(result.new_key_dir),
            "rotation_manifest": result.rotation_manifest,
            "findings": result.findings,
        }

    @key_rotation_router.get("/needs-rotation")
    def needs_rotation() -> Any:
        from ...key_management import KeyRotationManager

        return {"needs_rotation": bool(KeyRotationManager().needs_rotation())}

    @key_rotation_router.get("/history")
    def rotation_history() -> Any:
        from ...key_management import KeyRotationManager

        return KeyRotationManager().rotation_history()

except ImportError:
    pass
