"""Standardized data models for WebSentry findings and scan reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List


class Severity(str, Enum):
    """Risk severity levels ordered from highest to lowest."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        return order[self]


class FindingStatus(str, Enum):
    """Confidence classification distinguishing confirmed issues from indicators."""

    CONFIRMED = "Confirmed Vulnerability"
    POTENTIAL = "Potential Vulnerability"
    INCONCLUSIVE = "Inconclusive"
    INFO = "Informational"


class MappingType(str, Enum):
    """Clarifies whether an OWASP Top 10 mapping is direct or a related concept."""

    DIRECT = "Direct"
    RELATED = "Related"


@dataclass
class Finding:
    """Single vulnerability or misconfiguration finding with full triage context."""

    vulnerability: str
    affected_url: str
    module: str
    owasp_category: str
    owasp_mapping_type: str
    severity: str
    severity_rationale: str
    status: str
    evidence: str
    technical_explanation: str
    business_impact: str
    remediation: str
    remediation_snippets: Dict[str, str] = field(default_factory=dict)
    references: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_flat_dict(self) -> Dict[str, Any]:
        """Flattened dictionary suitable for CSV export."""
        return {
            "vulnerability": self.vulnerability,
            "affected_url": self.affected_url,
            "module": self.module,
            "owasp_category": self.owasp_category,
            "owasp_mapping_type": self.owasp_mapping_type,
            "severity": self.severity,
            "severity_rationale": self.severity_rationale,
            "status": self.status,
            "evidence": self.evidence,
            "technical_explanation": self.technical_explanation,
            "business_impact": self.business_impact,
            "remediation": self.remediation,
            "references": "; ".join(self.references),
        }


@dataclass
class ScanResult:
    """Complete output of a WebSentry scan run."""

    target_url: str
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    completed_at: str = ""
    safe_mode: bool = True
    requests_sent: int = 0
    modules_executed: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def finalize(self) -> None:
        self.completed_at = datetime.now(timezone.utc).isoformat()
        severity_order = {s.value: s.rank for s in Severity}
        self.findings.sort(
            key=lambda f: (severity_order.get(f.severity, 99), f.module, f.vulnerability)
        )

    def severity_counts(self) -> Dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "WebSentry",
            "version": "1.0.0",
            "target_url": self.target_url,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "safe_mode": self.safe_mode,
            "requests_sent": self.requests_sent,
            "modules_executed": self.modules_executed,
            "total_findings": len(self.findings),
            "severity_summary": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }
