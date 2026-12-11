"""Pydantic v2 request/response schemas for the ComplyChain REST API."""

from typing import Any, Optional

try:

    from pydantic import BaseModel

    class ScanRequest(BaseModel):
        tx_data: dict[str, Any]
        explain: bool = False
        rule_engine_path: Optional[str] = None

    class AssessRequest(BaseModel):
        name: str
        jurisdiction: str = "US"
        entity_type: str = "fintech"
        processes_card_payments: bool = False
        eu_nexus: bool = False
        employee_count: int = 0
        hipaa_covered_entity: bool = False

    class HealthResponse(BaseModel):
        status: str
        version: str

except ImportError:
    pass
