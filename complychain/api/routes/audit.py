"""Audit chain status, compliance report, and evidence export endpoints."""

from typing import Any, Optional

try:

    from fastapi import APIRouter, HTTPException
    from fastapi.responses import Response
    from pydantic import BaseModel

    router = APIRouter(prefix="/audit", tags=["audit"])

    class EvidenceRequest(BaseModel):
        regulations: Optional[list[str]] = None
        sign: bool = True

    @router.get("/status")
    def audit_status() -> Any:
        from ...verification import AuditChainVerifier

        result = AuditChainVerifier().verify()
        return result.to_dict()

    @router.get("/coverage")
    def audit_coverage() -> Any:
        """GLBAAuditor.calculate_coverage / calculate_merkle_root, previously uncallable."""
        from ...audit_system import GLBAAuditor

        auditor = GLBAAuditor()
        return {
            "coverage": auditor.calculate_coverage(),
            "merkle_root": auditor.calculate_merkle_root(),
            "entries": len(auditor.audit_log),
        }

    @router.get("/chain")
    def audit_chain() -> Any:
        import os
        from pathlib import Path

        audit_dir = Path(
            os.environ.get(
                "COMPLYCHAIN_AUDIT_DIR", str(Path.home() / ".complychain" / "audit")
            )
        )
        # read_chain prefers the append-only log; the audit_chain.json
        # snapshot is only refreshed on flush and is routinely stale.
        from ...audit_system import chain_exists, read_chain

        if not chain_exists(audit_dir):
            return {"entries": []}
        try:
            return read_chain(audit_dir)
        except Exception:
            return {"entries": [], "error": "Could not parse audit_chain.json"}

    @router.get("/report")
    def audit_report(report_type: str) -> Any:
        from ...audit_system import GLBAAuditor

        try:
            pdf_bytes = GLBAAuditor().generate_report(report_type)
        except Exception as exc:
            raise HTTPException(
                status_code=500, detail=f"Report generation failed: {exc}"
            ) from exc
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="glba_{report_type}_report.pdf"'
            },
        )

    @router.post("/evidence")
    def audit_evidence(req: EvidenceRequest) -> Any:
        import io
        import json
        import tempfile
        import zipfile
        from pathlib import Path

        from ...export.evidence import EvidencePackage

        try:
            with tempfile.TemporaryDirectory() as tmp_dir:
                output_path = Path(tmp_dir) / "evidence.zip"
                result_path = EvidencePackage().build(
                    regulations=req.regulations, output_path=output_path, sign=req.sign
                )
                content = result_path.read_bytes()
        except Exception as exc:
            raise HTTPException(
                status_code=500, detail=f"Evidence export failed: {exc}"
            ) from exc

        # Surface signing outcome in headers. The body is a ZIP, so a browser
        # client would otherwise have to unpack it just to discover that the
        # signature it asked for is missing — and previously nothing reported
        # that at all.
        headers = {
            "Content-Disposition": 'attachment; filename="complychain_evidence.zip"',
            "X-ComplyChain-Signed": "unknown",
        }
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                manifest = json.loads(zf.read("manifest.json"))
            headers["X-ComplyChain-Signed"] = (
                "true" if manifest.get("signed") else "false"
            )
            if manifest.get("signing_error"):
                # HTTP header values are latin-1; the reason text may contain
                # characters outside it (an em dash, say), which would otherwise
                # raise while building the response and turn a successful export
                # into a 500.
                reason = str(manifest["signing_error"])[:400]
                headers["X-ComplyChain-Signing-Error"] = reason.encode(
                    "latin-1", "replace"
                ).decode("latin-1")
        except Exception:
            # Reporting the signing state is a convenience; never fail the export
            # over it.
            pass

        return Response(content=content, media_type="application/zip", headers=headers)

except ImportError:
    pass
