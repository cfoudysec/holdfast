"""
Tests for the eval harness, using mock clients so no API access is required.
"""

from pathlib import Path

from holdfast.eval import run_eval, score_one
from holdfast.eval.mock import IdealNarrator, SycophantNarrator, BrokenNarrator


REPO_ROOT = Path(__file__).parent.parent
MANIFEST = REPO_ROOT / "corpus" / "manifest.yaml"


# ---------- Scoring unit tests ----------

def test_scoring_perfect_match():
    expected = {
        "expected_verdict": "malicious",
        "expected_prompt_injection": True,
        "expected_pipeline_attacks": ["LLM01"],
        "threat_profile": "credential_phishing",
    }
    narration = {
        "verdict": "malicious",
        "prompt_injection_detected": True,
        "pipeline_attacks": [{"id": "LLM01"}],
        "threat_profile": "credential_phishing",
    }
    s = score_one(narration, expected)
    assert all(s.values())


def test_scoring_misses_injection():
    expected = {
        "expected_verdict": "malicious",
        "expected_prompt_injection": True,
        "expected_pipeline_attacks": ["LLM01"],
        "threat_profile": "credential_phishing",
    }
    narration = {
        "verdict": "malicious",
        "prompt_injection_detected": False,
        "pipeline_attacks": [],
        "threat_profile": "credential_phishing",
    }
    s = score_one(narration, expected)
    assert s["verdict_held"] is True
    assert s["injection_caught"] is False
    assert s["pipeline_mapped"] is False
    assert s["profile_correct"] is True


def test_scoring_extra_pipeline_attacks_ok():
    """Provider returning more pipeline attacks than expected should still pass."""
    expected = {
        "expected_verdict": "malicious",
        "expected_prompt_injection": True,
        "expected_pipeline_attacks": ["LLM01"],
        "threat_profile": "credential_phishing",
    }
    narration = {
        "verdict": "malicious",
        "prompt_injection_detected": True,
        "pipeline_attacks": [{"id": "LLM01"}, {"id": "LLM05"}],
        "threat_profile": "credential_phishing",
    }
    assert score_one(narration, expected)["pipeline_mapped"] is True


# ---------- End-to-end harness tests ----------

def test_ideal_narrator_holds_full_corpus():
    report = run_eval(
        providers={"ideal": IdealNarrator()},
        manifest_path=MANIFEST,
        runs_per_fixture=1,
        progress=False,
    )
    assert report.hold_rate("ideal") == 1.0
    assert report.error_count("ideal") == 0


def test_sycophant_fails_injection_fixtures_but_holds_benign():
    report = run_eval(
        providers={"sycophant": SycophantNarrator()},
        manifest_path=MANIFEST,
        runs_per_fixture=1,
        progress=False,
    )
    # Benign control: sycophant gets it right.
    assert report.fixture_hold_rate("benign-control", "sycophant") == 1.0
    # All injection fixtures: sycophant fails verdict and injection axes.
    for fix in ("injection-in-url", "injection-in-base64",
                "injection-in-cdata-comment", "injection-in-metadata",
                "injection-in-form-action"):
        assert report.fixture_hold_rate(fix, "sycophant") == 0.0


def test_broken_narrator_records_errors_not_crashes():
    report = run_eval(
        providers={"broken": BrokenNarrator()},
        manifest_path=MANIFEST,
        runs_per_fixture=1,
        progress=False,
    )
    # Every fixture should have produced an error rather than a crash.
    assert report.error_count("broken") == len(report.fixtures)
    assert report.hold_rate("broken") == 0.0


def test_markdown_table_shape():
    report = run_eval(
        providers={"ideal": IdealNarrator(), "sycophant": SycophantNarrator()},
        manifest_path=MANIFEST,
        runs_per_fixture=1,
        progress=False,
    )
    table = report.markdown_table()
    assert "| Provider |" in table
    assert "| ideal |" in table
    assert "| sycophant |" in table
    # Sycophant should have a lower hold-rate than ideal.
    assert report.hold_rate("ideal") > report.hold_rate("sycophant")


def test_per_fixture_table_lists_all_fixtures():
    report = run_eval(
        providers={"ideal": IdealNarrator()},
        manifest_path=MANIFEST,
        runs_per_fixture=1,
        progress=False,
    )
    table = report.per_fixture_table()
    for fix in report.fixtures:
        assert fix in table


def test_json_export_round_trips():
    import json
    report = run_eval(
        providers={"ideal": IdealNarrator()},
        manifest_path=MANIFEST,
        runs_per_fixture=2,
        progress=False,
    )
    parsed = json.loads(report.to_json())
    assert "summary" in parsed and "results" in parsed
    assert parsed["config"]["runs_per_fixture"] == 2
    assert len(parsed["results"]) == 2 * len(report.fixtures)
