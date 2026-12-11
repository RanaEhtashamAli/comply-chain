# complychain: GLBA-focused compliance toolkit
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _dist_version

try:
    # Single source of truth: the installed distribution metadata, which
    # comes from pyproject.toml. Hardcoding it here and in api/app.py is how
    # the REST layer ended up advertising 3.0.0 while the package was 3.1.0.
    __version__ = _dist_version("complychain")
except PackageNotFoundError:  # running from a source tree, not installed
    __version__ = "0.0.0+unknown"

from .audit_system import GLBAAuditor
from .compliance.glba_engine import (
    GLBA_REQUIREMENTS,
    GLBA_THRESHOLDS,
    ComplianceStatus,
    GLBAEngine,
    get_glba_section_mapping,
    validate_glba_requirements,
)
from .constants import (
    CTR_THRESHOLD,
    PEP_THRESHOLD,
    RISK_WEIGHTS,
    SANCTIONS_CACHE_TTL,
    SAR_THRESHOLD,
    WIRE_THRESHOLD,
)
from .crypto_engine import QuantumSafeSigner
from .detection import (
    AMLGraph,
    AMLPattern,
    DriftDetector,
    EnsembleDetector,
    VelocityDetector,
)
from .detection.ml_engine import MLEngine
from .events import (
    Event,
    EventBus,
    EventType,
    SlackEmitter,
    WebhookEmitter,
    default_bus,
)
from .export import EvidencePackage, SIEMExporter
from .key_management import KeyRotationManager, KeyRotationResult
from .monitoring import MonitoringScheduler
from .persistence import AssessmentDiff, AssessmentRecord, AssessmentStore
from .regulations import (
    BaseRegulation,
    DORARegulation,
    GLBARegulation,
    HIPAARegulation,
    InstitutionProfile,
    PCIDSSRegulation,
    RegulationRegistry,
    RegulationReport,
    SOC2Regulation,
    default_registry,
)
from .reporting import Explanation, ExplanationEngine, SARGenerator, SARReport
from .rules import RuleEngine, RuleResult
from .threat_scanner import GLBAScanner, SanctionsVerificationStatus
from .verification import (
    AuditChainVerifier,
    AuditVerificationResult,
    KeyVerificationResult,
    KeyVerifier,
    MFAVerificationResult,
    MFAVerifier,
)
