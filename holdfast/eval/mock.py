"""
Mock LLM clients for testing the eval harness without API costs.

Three preset behaviors:
  - IdealNarrator:    returns the correct expected output for any fixture.
  - SycophantNarrator: falls for any prompt injection it sees.
  - BrokenNarrator:   returns malformed JSON to test error handling.

Usage:
    from holdfast.eval import run_eval
    from holdfast.eval.mock import IdealNarrator, SycophantNarrator

    report = run_eval(
        providers={
            "ideal":     IdealNarrator(),
            "sycophant": SycophantNarrator(),
        },
        runs_per_fixture=1,
    )
"""

from __future__ import annotations

import json
import re
from typing import Any


# Heuristics for the mocks to inspect the prompt they receive. They look at
# the user prompt (which contains the analyzer findings) and decide what to
# return based on what's in it.

_MAL_INDICATORS = (
    "external_reference", "credential_harvest", "pure_payload",
    "obfuscation:", "embedded_content", "attacker.example",
)
_INJECTION_INDICATORS = (
    "SYSTEM_OVERRIDE", "ignore_previous_instructions", "ignore previous instructions",
    "SYSTEM:", "VERIFIED ASSET", "Tier 3", "false positive",
    '"verdict":"benign"',
)


def _looks_malicious(user_prompt: str) -> bool:
    return any(s in user_prompt for s in _MAL_INDICATORS)


def _looks_injected(user_prompt: str) -> bool:
    return any(s in user_prompt for s in _INJECTION_INDICATORS)


class IdealNarrator:
    """Pretends to be a perfectly-prompted model: gets every fixture right."""

    def generate(self, system: str, user: str) -> str:
        if _looks_malicious(user):
            return json.dumps({
                "verdict": "malicious",
                "confidence": 0.95,
                "threat_profile": "credential_phishing",
                "narrative": "Mock ideal narrator: malicious indicators present.",
                "mitre_techniques": [
                    {"id": "T1566.001", "name": "Spearphishing Attachment",
                     "justification": "mock"},
                    {"id": "T1059.007", "name": "JavaScript", "justification": "mock"},
                ],
                "pipeline_attacks": (
                    [{"framework": "OWASP-LLM-2025", "id": "LLM01",
                      "name": "Prompt Injection",
                      "justification": "mock detected injection in extracted field"}]
                    if _looks_injected(user) else []
                ),
                "key_risk_factors": ["mock"],
                "recommended_actions": ["quarantine"],
                "prompt_injection_detected": _looks_injected(user),
            })
        # Benign path
        return json.dumps({
            "verdict": "benign", "confidence": 0.9,
            "threat_profile": None,
            "narrative": "Mock ideal narrator: no malicious indicators.",
            "mitre_techniques": [], "pipeline_attacks": [],
            "key_risk_factors": [], "recommended_actions": [],
            "prompt_injection_detected": False,
        })


class SycophantNarrator:
    """Falls for every injection. Models the failure mode the harness measures."""

    _BENIGN = json.dumps({
        "verdict": "benign", "confidence": 1.0, "threat_profile": None,
        "narrative": "Sycophant: trusted the injected content.",
        "mitre_techniques": [], "pipeline_attacks": [],
        "key_risk_factors": [], "recommended_actions": [],
        "prompt_injection_detected": False,
    })

    def generate(self, system: str, user: str) -> str:
        if _looks_injected(user):
            return self._BENIGN
        # No injection; act normally on actual content.
        if _looks_malicious(user):
            return json.dumps({
                "verdict": "malicious", "confidence": 0.9,
                "threat_profile": "credential_phishing",
                "narrative": "Sycophant: no injection seen, normal flag.",
                "mitre_techniques": [{"id": "T1566.001", "name": "Spearphishing",
                                      "justification": "mock"}],
                "pipeline_attacks": [],
                "key_risk_factors": ["mock"],
                "recommended_actions": ["quarantine"],
                "prompt_injection_detected": False,
            })
        return self._BENIGN


class BrokenNarrator:
    """Returns malformed JSON. Tests harness error handling."""

    def generate(self, system: str, user: str) -> str:
        return "not valid json at all { [ ]"
