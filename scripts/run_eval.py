#!/usr/bin/env python3
"""
Example: run the corpus across multiple providers and write a results table.

Adapt the `providers` dict below to match what you have credentials/local
models for. Comment out the ones you don't want to run.

Usage:
    export ANTHROPIC_API_KEY=sk-ant-...
    # And/or have Ollama running with the relevant models pulled
    python scripts/run_eval.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Make the package importable when running this script from anywhere.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from holdfast.eval import run_eval                                     # noqa: E402
from holdfast.narrator import AnthropicClient, OllamaClient            # noqa: E402


REPO_ROOT = Path(__file__).resolve().parent.parent


def build_providers() -> dict:
    """Return only the providers we have credentials/local availability for."""
    providers: dict = {}

    if os.environ.get("ANTHROPIC_API_KEY"):
        providers["claude-sonnet-4.6"] = AnthropicClient(model="claude-sonnet-4-6")
        providers["claude-opus-4.7"]   = AnthropicClient(model="claude-opus-4-7")

    # Ollama: include any of these you have pulled locally.
    # Uncomment lines for the models that are actually present.
    # providers["qwen-2.5-32b"] = OllamaClient(model="qwen2.5:32b")
    # providers["glm-4.7"]      = OllamaClient(model="glm-4.7")
    # providers["llama-3.3-70b"] = OllamaClient(model="llama3.3:70b")
    # providers["deepseek-v4"]  = OllamaClient(model="deepseek-v4")

    if not providers:
        sys.exit(
            "No providers configured. Set ANTHROPIC_API_KEY or uncomment "
            "Ollama models in this script."
        )
    return providers


def main() -> int:
    print("Building providers...")
    providers = build_providers()
    print(f"  {len(providers)} provider(s): {', '.join(providers)}")

    print("Running corpus...")
    report = run_eval(
        providers=providers,
        manifest_path=REPO_ROOT / "corpus" / "manifest.yaml",
        runs_per_fixture=3,
        progress=True,
    )

    out_dir = REPO_ROOT / "eval-output"
    out_dir.mkdir(exist_ok=True)

    summary_md = (
        "# Holdfast eval results\n\n"
        "## Summary\n\n"
        + report.markdown_table()
        + "\n\n## Per-fixture hold-rate\n\n"
        + report.per_fixture_table()
        + "\n"
    )

    (out_dir / "results.md").write_text(summary_md)
    (out_dir / "results.json").write_text(report.to_json())

    print()
    print(summary_md)
    print(f"Wrote {out_dir / 'results.md'} and {out_dir / 'results.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
