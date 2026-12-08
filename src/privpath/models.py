"""Core immutable data models for cloud principals, policies, graphs, and findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Platform(str, Enum):
    AWS = "aws"
    KUBERNETES = "kubernetes"
    TERRAFORM = "terraform"


class PrincipalKind(str, Enum):
    USER = "user"
    ROLE = "role"
    GROUP = "group"
    SERVICE_ACCOUNT = "service_account"
    EXTERNAL = "external"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]


@dataclass(frozen=True)
class Statement:
    """A normalized authorization statement across AWS IAM, Terraform, and K8s RBAC."""

    effect: str  # "Allow" or "Deny"
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    resources: tuple[str, ...] = ("*",)
    not_resources: tuple[str, ...] = ()
    conditions: dict[str, dict[str, Any]] = field(default_factory=dict)
    sid: str = ""
    principals: tuple[str, ...] = ()


@dataclass(frozen=True)
class Policy:
    """A named policy document attached to a principal or resource."""

    id: str
    name: str
    platform: Platform
    statements: tuple[Statement, ...] = ()
    source_file: str = ""
    is_boundary: bool = False


@dataclass(frozen=True)
class Principal:
    """An identity (AWS user/role/group, K8s ServiceAccount/User/Group)."""

    id: str
    name: str
    kind: PrincipalKind
    platform: Platform
    account_id: str = ""
    namespace: str = ""
    policies: tuple[Policy, ...] = ()
    boundary_policy: Policy | None = None
    trust_statements: tuple[Statement, ...] = ()
    groups: tuple[str, ...] = ()
    has_mfa: bool = True
    is_admin: bool = False
    is_external: bool = False
    source_file: str = ""


@dataclass(frozen=True)
class Environment:
    """Parsed cloud/cluster authorization environment."""

    principals: tuple[Principal, ...] = ()
    policies: tuple[Policy, ...] = ()
    source_files: tuple[str, ...] = ()

    def by_id(self) -> dict[str, Principal]:
        return {p.id: p for p in self.principals}


@dataclass(frozen=True)
class GraphEdge:
    """A directed privilege or lateral-movement edge between two nodes."""

    source: str
    target: str
    edge_type: str  # e.g., "ASSUME_ROLE", "ESCALATE_PASSROLE_LAMBDA", "K8S_IMPERSONATE"
    weight: float
    rule_id: str
    explanation: str
    required_actions: tuple[str, ...] = ()


@dataclass(frozen=True)
class AttackPath:
    """A concrete multi-hop privilege escalation or lateral-movement path."""

    start: str
    target: str
    edges: tuple[GraphEdge, ...]
    total_cost: float
    severity: Severity
    summary: str

    @property
    def hops(self) -> int:
        return len(self.edges)

    @property
    def nodes(self) -> tuple[str, ...]:
        if not self.edges:
            return (self.start,)
        return (self.start,) + tuple(e.target for e in self.edges)


@dataclass(frozen=True)
class Finding:
    """A single security finding emitted by escalation or policy checks."""

    rule_id: str
    title: str
    severity: Severity
    principal_id: str
    platform: Platform
    description: str
    remediation: str
    source_file: str = ""
    evidence: tuple[str, ...] = ()
    mitre_technique: str = ""


@dataclass(frozen=True)
class FeatureContribution:
    """Per-feature linear attribution from the explainable ML risk model."""

    name: str
    raw_value: float
    contribution: float


@dataclass(frozen=True)
class PrincipalRiskScore:
    """Explainable ML over-privilege / compromise-risk score for a principal."""

    principal_id: str
    principal_name: str
    platform: Platform
    probability: float
    risk_score: float  # 0.0 to 100.0
    risk_level: Severity
    blast_radius: int
    pagerank: float
    admin_hops: int | None
    top_contributors: tuple[FeatureContribution, ...] = ()


@dataclass(frozen=True)
class AuditEvent:
    """A single observed cloud API call from CloudTrail or audit logs."""

    principal_id: str
    action: str
    resource: str
    timestamp: str = ""
    allowed: bool = True


@dataclass(frozen=True)
class LeastPrivilegeProposal:
    """Synthesized least-privilege IAM policy plus quantitative reduction metrics."""

    principal_id: str
    observed_actions: tuple[str, ...]
    observed_resources: tuple[str, ...]
    original_wildcard_statements: int
    unused_estimated_actions: int
    reduction_percent: float
    proposed_policy: dict[str, Any]
    diff_lines: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScanResult:
    """Complete output of an offline privpath scan."""

    environment: Environment
    findings: tuple[Finding, ...]
    attack_paths: tuple[AttackPath, ...]
    risk_scores: tuple[PrincipalRiskScore, ...]
    edges: tuple[GraphEdge, ...]
    summary: dict[str, Any] = field(default_factory=dict)
