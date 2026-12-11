# complychain: GLBA-focused compliance toolkit
from importlib.metadata import PackageNotFoundError, version as _dist_version

try:
    # Single source of truth: the installed distribution metadata, which
    # comes from pyproject.toml. Hardcoding it here and in api/app.py is how
    # the REST layer ended up advertising 3.0.0 while the package was 3.1.0.
    __version__ = _dist_version("complychain")
except PackageNotFoundError:  # running from a source tree, not installed
    __version__ = "0.0.0+unknown"

from .threat_scanner import GLBAScanner, SanctionsVerificationStatus
from .audit_system import GLBAAuditor
from .crypto_engine import QuantumSafeSigner
from .detection.ml_engine import MLEngine
from .compliance.glba_engine import (
    GLBA_REQUIREMENTS,
    GLBA_THRESHOLDS,
    GLBAEngine,
    ComplianceStatus,
    validate_glba_requirements,
    get_glba_section_mapping,
)
from .constants import (
    CTR_THRESHOLD,
    SAR_THRESHOLD,
    WIRE_THRESHOLD,
    PEP_THRESHOLD,
    SANCTIONS_CACHE_TTL,
    RISK_WEIGHTS,
)
from .regulations import (
    BaseRegulation,
    InstitutionProfile,
    RegulationReport,
    RegulationRegistry,
    default_registry,
    GLBARegulation,
    PCIDSSRegulation,
    DORARegulation,
    SOC2Regulation,
    HIPAARegulation,
)
from .persistence import AssessmentStore, AssessmentRecord, AssessmentDiff
from .events import EventBus, EventType, Event, WebhookEmitter, SlackEmitter, default_bus
from .verification import (
    KeyVerifier, KeyVerificationResult,
    AuditChainVerifier, AuditVerificationResult,
    MFAVerifier, MFAVerificationResult,
)
from .detection import VelocityDetector, EnsembleDetector, DriftDetector, AMLGraph, AMLPattern
from .reporting import SARGenerator, SARReport, ExplanationEngine, Explanation
from .rules import RuleEngine, RuleResult
from .export import SIEMExporter, EvidencePackage
from .key_management import KeyRotationManager, KeyRotationResult
from .monitoring import MonitoringScheduler
