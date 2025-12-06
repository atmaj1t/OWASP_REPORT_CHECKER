"""
Data models for the OWASP Dependency-Check False Positive Detector.
"""
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from enum import Enum


class Severity(Enum):
    """CVE severity levels."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingType(Enum):
    """Type of vulnerability finding."""
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    UNCERTAIN = "UNCERTAIN"


class Ecosystem(Enum):
    """Supported package ecosystems."""
    MAVEN = "maven"
    GRADLE = "gradle"
    NPM = "npm"
    YARN = "yarn"
    PIP = "pip"
    POETRY = "poetry"
    NUGET = "nuget"
    UNKNOWN = "unknown"


@dataclass
class CVE:
    """CVE information."""
    id: str
    severity: Severity
    description: str
    base_score: Optional[float] = None
    published_date: Optional[str] = None


@dataclass
class Evidence:
    """Evidence from OWASP Dependency-Check report."""
    cpe: Optional[str] = None
    purl: Optional[str] = None
    filename: Optional[str] = None
    vendor: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None


@dataclass
class Dependency:
    """Project dependency information."""
    name: str
    version: str
    ecosystem: Ecosystem
    path: Optional[str] = None
    parent: Optional[str] = None
    scope: Optional[str] = None  # e.g., "test", "compile", "dev", "runtime"
    direct: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class VulnerabilityFinding:
    """Vulnerability finding from OWASP report."""
    dependency_name: str
    dependency_version: str
    file_path: str
    cves: List[CVE]
    evidence: Evidence
    ecosystem: Ecosystem


@dataclass
class FalsePositiveReason:
    """Reason for classifying a finding as false positive."""
    reason_type: str  # "version_mismatch", "wrong_component", "unused", "shadowed", "non_executable"
    explanation: str
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ValidatedFinding:
    """Validated vulnerability finding."""
    finding: VulnerabilityFinding
    finding_type: FindingType
    false_positive_reason: Optional[FalsePositiveReason] = None
    matched_dependency: Optional[Dependency] = None
    confidence: float = 1.0
    suppression_snippet: Optional[str] = None


@dataclass
class DependencyGraph:
    """Complete dependency graph for a project."""
    dependencies: Dict[str, Dependency] = field(default_factory=dict)
    direct_dependencies: List[str] = field(default_factory=list)
    ecosystem: Ecosystem = Ecosystem.UNKNOWN


@dataclass
class ValidationReport:
    """Final validation report."""
    verified_vulnerabilities: List[ValidatedFinding]
    false_positives: List[ValidatedFinding]
    uncertain_findings: List[ValidatedFinding]
    summary: Dict[str, Any] = field(default_factory=dict)
    dependency_graph: Optional[DependencyGraph] = None

