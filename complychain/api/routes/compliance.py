"""
GLBA compliance-programme endpoints.

Thin REST over four modules that were previously reachable only from Python:
vendor management (§314.4(f)), employee training (§314.4(e)), change management
(§314.4(c)(7)), and data inventory / disposal (§314.4(c)(2) and (c)(6)).

Managers are constructed per request. All four persist to env-var-configured
directories that Dockerfile.api points at the mounted volume, so there is no
shared in-process state to coordinate.

The two file-touching modules are deliberately NOT given caller-supplied
absolute paths — see complychain/compliance/sandbox.py for why.
"""

import logging
from dataclasses import asdict
from typing import Any, Optional

logger = logging.getLogger(__name__)

try:

    from fastapi import APIRouter, HTTPException
    from fastapi.responses import PlainTextResponse
    from pydantic import BaseModel

    from ...compliance.sandbox import (
        SandboxViolation,
        managed_root,
        relative_to_root,
        resolve_managed_path,
    )

    router = APIRouter(prefix="/compliance", tags=["compliance"])

    # -----------------------------------------------------------------
    # Vendors — §314.4(f)
    # -----------------------------------------------------------------

    class RegisterVendorRequest(BaseModel):
        name: str
        service_type: str
        contact_email: str
        risk_level: str = "medium"

    class AssessVendorRequest(BaseModel):
        risk_level: str
        findings: Optional[list[str]] = None
        assessor: Optional[str] = None

    class ContractRequest(BaseModel):
        requirements: list[str]
        expiry_date: str

    def _vendors() -> Any:
        from ...compliance.vendor_management import VendorManager

        return VendorManager()

    @router.get("/vendors")
    def list_vendors() -> Any:
        return [asdict(v) for v in _vendors().list_vendors()]

    @router.post("/vendors")
    def register_vendor(req: RegisterVendorRequest) -> Any:
        try:
            vendor_id = _vendors().register_vendor(
                name=req.name,
                service_type=req.service_type,
                contact_email=req.contact_email,
                risk_level=req.risk_level,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Could not register vendor: {exc}"
            ) from exc
        return {"vendor_id": vendor_id}

    @router.get("/vendors/report")
    def vendor_report() -> Any:
        m = _vendors()
        return {
            **m.compliance_report(),
            "overdue_assessments": [asdict(v) for v in m.get_overdue_assessments()],
            "expired_contracts": [asdict(v) for v in m.get_expired_contracts()],
        }

    @router.get("/vendors/{vendor_id}")
    def get_vendor(vendor_id: str) -> Any:
        vendor = _vendors().get_vendor(vendor_id)
        if vendor is None:
            raise HTTPException(status_code=404, detail="Vendor not found.")
        return asdict(vendor)

    @router.post("/vendors/{vendor_id}/assess")
    def assess_vendor(vendor_id: str, req: AssessVendorRequest) -> Any:
        ok = _vendors().assess_vendor(
            vendor_id=vendor_id,
            risk_level=req.risk_level,
            findings=req.findings,
            assessor=req.assessor,
        )
        if not ok:
            raise HTTPException(status_code=404, detail="Vendor not found.")
        return {"ok": True}

    @router.post("/vendors/{vendor_id}/contract")
    def record_contract(vendor_id: str, req: ContractRequest) -> Any:
        ok = _vendors().record_contract(
            vendor_id=vendor_id,
            requirements=req.requirements,
            expiry_date=req.expiry_date,
        )
        if not ok:
            raise HTTPException(status_code=404, detail="Vendor not found.")
        return {"ok": True}

    # -----------------------------------------------------------------
    # Training — §314.4(e)
    # -----------------------------------------------------------------

    class AssignTrainingRequest(BaseModel):
        employee_id: str
        course_id: Optional[str] = None
        due_days: Optional[int] = None

    class CompleteTrainingRequest(BaseModel):
        employee_id: str
        course_id: str
        score: Optional[float] = None

    def _training() -> Any:
        from ...compliance.training import TrainingManager

        return TrainingManager()

    @router.get("/training/report")
    def training_report() -> Any:
        return _training().compliance_report()

    @router.get("/training/courses")
    def training_courses() -> Any:
        from ...compliance.training import REQUIRED_COURSES

        return {"required_courses": list(REQUIRED_COURSES)}

    @router.post("/training/assign")
    def assign_training(req: AssignTrainingRequest) -> Any:
        m = _training()
        try:
            if req.course_id:
                record = m.assign(req.employee_id, req.course_id, due_days=req.due_days)
                return {"assigned": [asdict(record)]}
            # No course named: assign the full required curriculum, which is the
            # common case when onboarding someone.
            records = m.assign_all_required(req.employee_id, due_days=req.due_days)
            return {"assigned": [asdict(r) for r in records]}
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Could not assign training: {exc}"
            ) from exc

    @router.post("/training/complete")
    def complete_training(req: CompleteTrainingRequest) -> Any:
        ok = _training().complete(req.employee_id, req.course_id, score=req.score)
        if not ok:
            raise HTTPException(
                status_code=404,
                detail="No such training assignment for that employee and course.",
            )
        return {"ok": True}

    @router.post("/training/refresh-overdue")
    def refresh_overdue() -> Any:
        return {"overdue": [asdict(r) for r in _training().refresh_overdue()]}

    @router.get("/training/employees/{employee_id}")
    def employee_summary(employee_id: str) -> Any:
        """
        Progress through assigned courses *and* completion of the required
        set. The two differ: an employee assigned one course and completing it
        is at 100% of their assignments and still not compliant.
        """
        from ...compliance.training import REQUIRED_COURSES

        summary = _training().employee_summary(employee_id)
        summary["required_courses"] = list(REQUIRED_COURSES)
        return summary

    # -----------------------------------------------------------------
    # Change management — §314.4(c)(7)
    # -----------------------------------------------------------------

    class RecordChangeRequest(BaseModel):
        change_type: str
        component: str
        description: str
        changed_by: str
        before: Optional[Any] = None
        after: Optional[Any] = None
        ticket_id: Optional[str] = None

    def _changes() -> Any:
        from ...compliance.change_management import ChangeManager

        return ChangeManager()

    @router.get("/changes")
    def list_changes(limit: int = 50, component: Optional[str] = None) -> Any:
        m = _changes()
        if component:
            return m.get_by_component(component)
        return m.get_recent(limit=limit)

    @router.post("/changes")
    def record_change(req: RecordChangeRequest) -> Any:
        try:
            change_id = _changes().record(
                change_type=req.change_type,
                component=req.component,
                description=req.description,
                changed_by=req.changed_by,
                before=req.before,
                after=req.after,
                ticket_id=req.ticket_id,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Could not record change: {exc}"
            ) from exc
        return {"change_id": change_id}

    # -----------------------------------------------------------------
    # Managed data — §314.4(c)(2) inventory and (c)(6) disposal
    #
    # Every path below is resolved through the sandbox. Nothing here accepts an
    # absolute path, and symlinks are refused outright.
    # -----------------------------------------------------------------

    class ScanRequest(BaseModel):
        subpath: Optional[str] = None
        extensions: Optional[list[str]] = None

    class DisposeRequest(BaseModel):
        subpath: str
        reason: str = "retention_policy"
        # Deliberately not a boolean: a typed literal cannot be set by an
        # accidental `{"confirm": true}` or a replayed default.
        confirm: str

    def _sandbox_error(exc: SandboxViolation) -> HTTPException:
        return HTTPException(status_code=400, detail=str(exc))

    @router.get("/managed-data")
    def list_managed_data() -> Any:
        """
        List what is actually in the managed root, so the UI never asks anyone
        to type a path blind before deleting something.
        """
        root = managed_root()
        # dict[str, Any]: the values are two strs and an int|None, so an
        # inferred type from the first keys made size_bytes incompatible.
        entries: list[dict[str, Any]] = []
        for path in sorted(root.rglob("*")):
            if path.is_symlink():
                # Surfaced rather than hidden: an operator should see that it is
                # there and that the API will refuse to act on it.
                entries.append(
                    {
                        "path": relative_to_root(path),
                        "type": "symlink",
                        "size_bytes": None,
                    }
                )
                continue
            entries.append(
                {
                    "path": relative_to_root(path),
                    "type": "directory" if path.is_dir() else "file",
                    "size_bytes": path.stat().st_size if path.is_file() else None,
                }
            )
        return {"root": str(root), "entries": entries}

    @router.post("/data-inventory/scan")
    def scan_data_inventory(req: ScanRequest) -> Any:
        from ...compliance.data_inventory import DataInventoryScanner

        try:
            target = resolve_managed_path(req.subpath)
        except SandboxViolation as exc:
            raise _sandbox_error(exc) from exc

        if not target.is_dir():
            raise HTTPException(
                status_code=400, detail="Scan target must be a directory."
            )

        try:
            report = DataInventoryScanner().scan(target, extensions=req.extensions)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Scan failed: {exc}") from exc

        data = asdict(report)
        # Report paths relative to the root; the absolute layout is not the
        # caller's business.
        data["root_directory"] = relative_to_root(target) or "."
        for record in data.get("records", []):
            from pathlib import Path as _P

            record["path"] = relative_to_root(_P(record["path"]))
        return data

    class SaveReportRequest(BaseModel):
        subpath: Optional[str] = None
        filename: str = "data_inventory_report.json"
        extensions: Optional[list[str]] = None

    @router.post("/data-inventory/save-report")
    def save_inventory_report(req: SaveReportRequest) -> Any:
        """
        Scan and persist the report inside the managed directory.

        The output filename is sandboxed like every other path here — a report
        writer that accepts an arbitrary destination is an arbitrary file write.
        """
        from ...compliance.data_inventory import DataInventoryScanner

        try:
            target = resolve_managed_path(req.subpath)
            destination = resolve_managed_path(req.filename, must_exist=False)
        except SandboxViolation as exc:
            raise _sandbox_error(exc) from exc
        if not target.is_dir():
            raise HTTPException(
                status_code=400, detail="Scan target must be a directory."
            )

        scanner = DataInventoryScanner()
        try:
            report = scanner.scan(target, extensions=req.extensions)
            scanner.save_report(report, destination)
        except Exception as exc:
            raise HTTPException(
                status_code=500, detail=f"Could not save report: {exc}"
            ) from exc
        return {
            "saved_to": relative_to_root(destination),
            "total_files": report.total_files,
        }

    @router.post("/data-disposal/dispose")
    def dispose_data(req: DisposeRequest) -> Any:
        from ...compliance.data_disposal import DataDisposal

        if req.confirm != "DISPOSE":
            raise HTTPException(
                status_code=400,
                detail='Disposal is irreversible. Send {"confirm": "DISPOSE"} to proceed.',
            )

        try:
            target = resolve_managed_path(req.subpath)
        except SandboxViolation as exc:
            raise _sandbox_error(exc) from exc

        if target.is_dir():
            raise HTTPException(
                status_code=400,
                detail="Refusing to dispose of a directory. Name a single file.",
            )

        disposed = DataDisposal().dispose(target, reason=req.reason)
        if not disposed:
            raise HTTPException(
                status_code=500, detail="Disposal failed; the file was left in place."
            )
        return {"ok": True, "disposed": req.subpath, "reason": req.reason}

    # -----------------------------------------------------------------
    # Live compliance assessment
    # -----------------------------------------------------------------

    @router.get("/glba/sections")
    def glba_sections() -> Any:
        """
        The control_id -> §314.4 section mapping, plus the library's own check
        that its requirements table covers all thirteen sections.

        Both functions existed and were called by nothing, so a client had no
        way to map a control back to the regulation it comes from.
        """
        from ...compliance.glba_engine import (
            get_glba_section_mapping,
            validate_glba_requirements,
        )

        mapping = get_glba_section_mapping()
        return {
            "sections": mapping,
            "count": len(mapping),
            # False would mean the shipped requirements table has drifted from
            # the thirteen sections the rule defines — a defect in this build,
            # not in the user's compliance posture.
            "requirements_table_complete": validate_glba_requirements(),
        }

    class ComplianceCheckRequest(BaseModel):
        institution_name: str = "ComplyChain Institution"
        # 'text' renders the report through format_glba_report, which produced
        # a human-readable assessment that nothing ever called.
        fmt: str = "json"

    @router.post("/check")
    def compliance_check(req: ComplianceCheckRequest) -> Any:
        """
        A real assessment of the 13 GLBA §314.4 controls.

        /compliance/show reports static config flags and therefore reads "not
        configured" for everything on a deployment without a config.yaml. This
        runs GLBAEngine, which inspects live environment and filesystem state —
        the capability existed but was wired to nothing (the CLI's
        `compliance check` is a stub that prints a message and exits 0).
        """
        from ...compliance.glba_engine import GLBAEngine, format_glba_report

        fmt = (req.fmt or "json").lower()
        if fmt not in ("json", "text"):
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported format '{req.fmt}'. Use 'json' or 'text'.",
            )

        try:
            report = GLBAEngine(req.institution_name).assess_compliance()
        except Exception as exc:
            logger.exception("Compliance assessment failed")
            raise HTTPException(
                status_code=500, detail=f"Compliance assessment failed: {exc}"
            ) from exc

        if fmt == "text":
            return PlainTextResponse(format_glba_report(report))

        return {
            "institution_name": report.institution_name,
            "report_date": report.report_date.isoformat(),
            "next_review_date": report.next_review_date.isoformat(),
            "overall_status": report.overall_status.value,
            "risk_score": report.risk_score,
            "recommendations": list(report.recommendations),
            "controls": {
                control_id: {
                    "section": c.section,
                    "title": c.title,
                    "status": c.status.value,
                    "last_audit": c.last_audit.isoformat(),
                    "next_audit": c.next_audit.isoformat(),
                    "findings": list(c.findings),
                    "remediation_required": c.remediation_required,
                }
                for control_id, c in report.controls.items()
            },
        }

    class TransactionCheckRequest(BaseModel):
        amount: float
        transaction_type: str = "wire"
        institution_name: str = "ComplyChain Institution"
        # Customer attributes cannot be inferred from an amount, so they are
        # supplied rather than assumed.
        high_risk_customer: bool = False
        politically_exposed: bool = False

    @router.post("/transaction-check")
    def transaction_check(req: TransactionCheckRequest) -> Any:
        """GLBAEngine.check_transaction_compliance — thresholds for one transaction."""
        from ...compliance.glba_engine import GLBAEngine

        try:
            return GLBAEngine(req.institution_name).check_transaction_compliance(
                req.amount,
                req.transaction_type,
                high_risk_customer=req.high_risk_customer,
                politically_exposed=req.politically_exposed,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"Transaction check failed: {exc}"
            ) from exc

    @router.get("/matrix")
    def compliance_matrix(institution_name: str = "ComplyChain Institution") -> Any:
        """
        The control matrix. assess_compliance() must run first or every control
        reads PENDING, which is the constructor default rather than a verdict.
        """
        from ...compliance.glba_engine import GLBAEngine

        engine = GLBAEngine(institution_name)
        engine.assess_compliance()
        return engine.generate_compliance_matrix()

    class RetentionRequest(BaseModel):
        subpath: Optional[str] = None
        max_age_days: int
        pattern: str = "*"
        dry_run: bool = True
        confirm: Optional[str] = None

    @router.post("/data-disposal/enforce-retention")
    def enforce_retention(req: RetentionRequest) -> Any:
        """
        Bulk retention enforcement, sandboxed exactly as single-file disposal is.

        Defaults to dry_run: this deletes an unbounded number of files, so the
        safe mode is the default and the destructive mode needs the same typed
        confirmation.
        """
        from ...compliance.data_disposal import DataDisposal

        if not req.dry_run and req.confirm != "DISPOSE":
            raise HTTPException(
                status_code=400,
                detail='Live retention enforcement is irreversible. Send {"confirm": "DISPOSE"} or use dry_run.',
            )
        if req.max_age_days < 0:
            raise HTTPException(
                status_code=400, detail="max_age_days must not be negative."
            )

        try:
            target = resolve_managed_path(req.subpath)
        except SandboxViolation as exc:
            raise _sandbox_error(exc) from exc
        if not target.is_dir():
            raise HTTPException(
                status_code=400, detail="Retention target must be a directory."
            )

        try:
            affected = DataDisposal().enforce_retention(
                target,
                max_age_days=req.max_age_days,
                pattern=req.pattern,
                dry_run=req.dry_run,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=500, detail=f"Retention enforcement failed: {exc}"
            ) from exc

        return {
            "dry_run": req.dry_run,
            "count": len(affected),
            "files": [relative_to_root(p) for p in affected],
        }

    class ConfigChangeRequest(BaseModel):
        key: str
        before: Any = None
        after: Any = None
        changed_by: str
        ticket_id: Optional[str] = None

    @router.post("/changes/config")
    def record_config_change(req: ConfigChangeRequest) -> Any:
        change_id = _changes().record_config_change(
            key=req.key,
            before=req.before,
            after=req.after,
            changed_by=req.changed_by,
            ticket_id=req.ticket_id,
        )
        return {"change_id": change_id}

    class KeyRotationChangeRequest(BaseModel):
        algorithm: str
        changed_by: str
        ticket_id: Optional[str] = None

    @router.post("/changes/key-rotation")
    def record_key_rotation(req: KeyRotationChangeRequest) -> Any:
        change_id = _changes().record_key_rotation(
            algorithm=req.algorithm,
            changed_by=req.changed_by,
            ticket_id=req.ticket_id,
        )
        return {"change_id": change_id}

except ImportError:
    pass
