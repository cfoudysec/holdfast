"""
Narrator: glues the analyzer result to an LLM, returns a parsed assessment.

Provider abstraction is deliberately tiny — a Protocol with one method.
Drop in LiteLLM later if you outgrow it. The teaching point is that
NO BUSINESS LOGIC depends on which provider answers. Same prompt,
same parser, different backend.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from .base import AnalyzerResult
from .prompts import SYSTEM_PROMPT, build_user_prompt


# ---------- Provider protocol ----------

class LLMClient(Protocol):
    """Anything that can take (system, user) and return a JSON string."""
    def generate(self, system: str, user: str) -> str: ...


# ---------- Concrete providers ----------

@dataclass
class AnthropicClient:
    """Claude via the Anthropic API. Use for the reference implementation."""
    model: str = "claude-sonnet-4-6"
    max_tokens: int = 4096
    api_key: str | None = None

    def generate(self, system: str, user: str) -> str:
        key = self.api_key or os.environ["ANTHROPIC_API_KEY"]
        r = httpx.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": self.model,
                "max_tokens": self.max_tokens,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            },
            timeout=60.0,
        )
        r.raise_for_status()
        data = r.json()
        # content is a list of blocks; concatenate text blocks.
        return "".join(b["text"] for b in data["content"] if b["type"] == "text")


@dataclass
class OllamaClient:
    """Local model via Ollama. Use for the offline / reader-friendly path."""
    model: str = "qwen2.5:32b"            # or glm-4, deepseek, llama3.3, ...
    host: str = "http://localhost:11434"

    def generate(self, system: str, user: str) -> str:
        r = httpx.post(
            f"{self.host}/api/chat",
            json={
                "model": self.model,
                "stream": False,
                "format": "json",       # Ollama-native JSON mode
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            },
            timeout=120.0,
        )
        r.raise_for_status()
        return r.json()["message"]["content"]


# ---------- Narrator ----------

class Narrator:
    def __init__(self, client: LLMClient):
        self.client = client

    def narrate(self, result: AnalyzerResult) -> dict[str, Any]:
        raw = self.client.generate(SYSTEM_PROMPT, build_user_prompt(result))
        return _parse_json(raw)


def _parse_json(text: str) -> dict[str, Any]:
    """Tolerant JSON extraction — strips markdown fences if a model added them."""
    t = text.strip()
    if t.startswith("```"):
        t = t.split("```", 2)[1]
        if t.startswith("json"):
            t = t[4:]
        t = t.rsplit("```", 1)[0].strip()
    return json.loads(t)
