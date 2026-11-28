"""Presentation models. Original evidence stays unchanged on disk."""
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Issue:
    level: str
    scope: str
    message: str


@dataclass
class Bundle:
    evaluation_id: str
    derived_id: str
    protocol: dict = field(default_factory=dict)
    dataset: dict = field(default_factory=dict)
    metrics: dict = field(default_factory=dict)
    index: list = field(default_factory=list)
    comparison: list = field(default_factory=list)
    manifests: dict = field(default_factory=dict)
    issues: list[Issue] = field(default_factory=list)
    metrics_verified: bool = False


@dataclass
class AlertCollection:
    records: list[dict[str, Any]] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    inspected_runs: int = 0
    empty_runs: int = 0
