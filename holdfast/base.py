"""
Analyzer base contract.

Every file-type analyzer (SVG, PDF, OOXML, LNK, MSI, EML, ...) returns the
same structured result shape. Downstream consumers (risk scorer, narrator,
API surface, UI) work against this contract, not against analyzer-specific
output. That's what lets you add a new analyzer without touching anything
else.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class RiskFactor:
    """A single deterministic finding extracted from the file."""

    category: str           # e.g. "script", "obfuscation", "external_reference"
    description: str        # human-readable, e.g. "Inline <script> tag"
    weight: float           # contribution to composite risk score, 0.0-1.0
    evidence: str = ""      # the matched substring, truncated. UNTRUSTED.


@dataclass
class AnalyzerResult:
    """
    Structured output from a file analyzer.

    All string fields under `risk_factors[*].evidence`, `extracted_urls`, and
    `decoded_payloads` are attacker-controlled and must be treated as
    untrusted data downstream — including by the LLM narrator.
    """

    file_type: str                              # "svg", "pdf", "eml", ...
    file_size: int
    sha256: str

    risk_factors: list[RiskFactor] = field(default_factory=list)
    extracted_urls: list[str] = field(default_factory=list)
    extracted_comments: list[str] = field(default_factory=list)
    extracted_metadata: dict[str, str] = field(default_factory=dict)
    extracted_form_actions: list[str] = field(default_factory=list)
    decoded_payloads: list[str] = field(default_factory=list)
    metrics: dict[str, float] = field(default_factory=dict)   # entropy, ratios, counts

    @property
    def composite_score(self) -> float:
        """Sum of weights, capped at 1.0. Replace with whatever scoring model fits."""
        return min(1.0, sum(rf.weight for rf in self.risk_factors))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class BaseAnalyzer(ABC):
    """Subclass per file type. Keep deterministic — no LLM calls in here."""

    file_type: str = ""

    @abstractmethod
    def analyze(self, content: bytes, filename: str = "") -> AnalyzerResult:
        ...
