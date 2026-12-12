"""
Multi-factor authentication enrolment — GLBA §314.4(c)(5).

MFAVerifier previously ran only inside the evidence package, and MFAManager was
unreachable, so the live compliance check could report §314.4(c)(5) as
non-compliant while the product offered no way to do anything about it. These
endpoints close that loop.

Enrolment secrets are TOTP seeds. The secret and provisioning URI are returned
exactly once, at enrolment — afterwards only enrolment status is readable, so a
compromised API key cannot enumerate existing users' seeds.
"""

import logging
from typing import Any

logger = logging.getLogger(__name__)

try:

    from fastapi import APIRouter, HTTPException
    from pydantic import BaseModel

    router = APIRouter(prefix="/mfa", tags=["mfa"])

    def _manager() -> Any:
        from ...compliance.mfa import MFAManager

        return MFAManager()

    class EnrollRequest(BaseModel):
        user_id: str
        issuer: str = "ComplyChain"

    class VerifyRequest(BaseModel):
        user_id: str
        code: str

    @router.post("/enroll")
    def enroll(req: EnrollRequest) -> Any:
        """
        Enrol a user and return the TOTP secret and provisioning URI.

        This is the only time the secret is returned. Re-enrolling replaces it.
        """
        try:
            secret, uri = _manager().enroll(req.user_id, issuer=req.issuer)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Enrolment failed: {exc}"
            ) from exc
        return {
            "user_id": req.user_id,
            "secret": secret,
            "provisioning_uri": uri,
            "note": "Store this now — the secret is not retrievable again.",
        }

    @router.get("/users/{user_id}")
    def status(user_id: str) -> Any:
        """Enrolment status only. Never returns the secret."""
        m = _manager()
        data = m.status(user_id)
        if isinstance(data, dict):
            data.pop("secret", None)
        return {"user_id": user_id, "enrolled": m.is_enrolled(user_id), "status": data}

    @router.post("/verify")
    def verify(req: VerifyRequest) -> Any:
        try:
            valid = _manager().verify(req.user_id, req.code)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Verification failed: {exc}"
            ) from exc
        return {"user_id": req.user_id, "valid": bool(valid)}

    @router.delete("/users/{user_id}", status_code=200)
    def disable(user_id: str) -> Any:
        m = _manager()
        if not m.is_enrolled(user_id):
            raise HTTPException(status_code=404, detail="User is not enrolled.")
        m.disable(user_id)
        return {"ok": True, "user_id": user_id}

    @router.get("/verification")
    def verification() -> Any:
        """The MFAVerifier result that the evidence package embeds."""
        from ...verification import MFAVerifier

        return MFAVerifier().verify().to_dict()

except ImportError:
    pass
