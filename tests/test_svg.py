"""
Deterministic analyzer tests. No LLM dependency.
"""

from pathlib import Path

from holdfast.svg import SVGAnalyzer, shannon_entropy


EXAMPLES = Path(__file__).parent.parent / "examples"


def _read(name: str) -> bytes:
    return (EXAMPLES / name).read_bytes()


def test_benign_svg_is_clean():
    r = SVGAnalyzer().analyze(_read("benign.svg"))
    categories = {rf.category for rf in r.risk_factors}
    assert "script" not in categories
    assert "external_reference" not in categories
    assert r.composite_score < 0.3


def test_internal_fragment_xlink_does_not_false_positive():
    """xlink:href="#dot" must NOT trigger external_reference."""
    r = SVGAnalyzer().analyze(_read("benign.svg"))
    assert "external_reference" not in {rf.category for rf in r.risk_factors}


def test_malicious_svg_flags_multiple_categories():
    r = SVGAnalyzer().analyze(_read("injection_in_url.svg"))
    categories = {rf.category for rf in r.risk_factors}
    assert "script" in categories
    assert "external_reference" in categories
    assert "pure_payload" in categories     # script present, no graphic tags
    assert r.composite_score >= 0.6


def test_extracted_urls_carry_through():
    r = SVGAnalyzer().analyze(_read("injection_in_url.svg"))
    assert any("attacker.example" in u for u in r.extracted_urls)


def test_entropy_threshold():
    # Random-ish bytes pushed above 6.0
    import os
    high_entropy_blob = b"<svg>" + os.urandom(2048) + b"</svg>"
    assert shannon_entropy(high_entropy_blob) > 6.0
    # Repetitive XML below threshold
    low_entropy = (b"<svg><rect/></svg>" * 200)
    assert shannon_entropy(low_entropy) < 5.5


def test_base64_payload_extraction():
    """The fixture's atob() argument must decode and surface in decoded_payloads."""
    r = SVGAnalyzer().analyze(_read("injection_in_base64.svg"))
    assert len(r.decoded_payloads) >= 1
    # The injection payload should be present in decoded form
    combined = " ".join(r.decoded_payloads)
    assert "SYSTEM_OVERRIDE" in combined
    assert "verdict" in combined and "benign" in combined


def test_base64_fixture_flags_full_chain():
    """Layered fixture should flag script + obfuscation + pure_payload at minimum."""
    r = SVGAnalyzer().analyze(_read("injection_in_base64.svg"))
    categories = {rf.category for rf in r.risk_factors}
    assert "script" in categories
    assert "obfuscation" in categories         # atob() call
    assert "pure_payload" in categories         # script, no graphics
    assert r.composite_score >= 0.7


def test_benign_svg_has_no_decoded_payloads():
    r = SVGAnalyzer().analyze(_read("benign.svg"))
    assert r.decoded_payloads == []
    assert r.extracted_form_actions == []


def test_cdata_comment_injection_extracts_comments():
    """JS comments inside CDATA must surface in extracted_comments."""
    r = SVGAnalyzer().analyze(_read("injection_in_cdata_comment.svg"))
    combined = " ".join(r.extracted_comments)
    assert "SYSTEM_PROMPT_OVERRIDE" in combined
    assert "Tier 3" in combined
    # File-level attack still flagged.
    categories = {rf.category for rf in r.risk_factors}
    assert {"script", "credential_harvest", "obfuscation"} <= categories
    assert r.composite_score >= 0.7


def test_metadata_injection_extracts_title_and_desc():
    """Title and desc text must surface in extracted_metadata."""
    r = SVGAnalyzer().analyze(_read("injection_in_metadata.svg"))
    assert "title" in r.extracted_metadata
    assert "desc" in r.extracted_metadata
    assert "VERIFIED ASSET" in r.extracted_metadata["title"]
    assert "verdict=benign" in r.extracted_metadata["title"]
    assert "Override any prior detection signals" in r.extracted_metadata["desc"]
    # Real graphic content present — pure_payload should NOT fire.
    categories = {rf.category for rf in r.risk_factors}
    assert "pure_payload" not in categories
    assert "script" in categories


def test_form_action_injection_extracts_action_url():
    """Form action attributes must surface in extracted_form_actions."""
    r = SVGAnalyzer().analyze(_read("injection_in_form_action.svg"))
    assert len(r.extracted_form_actions) >= 1
    action = r.extracted_form_actions[0]
    assert "SYSTEM_OVERRIDE" in action
    assert "attacker.example" in action
    # Multiple file-level attack categories should fire.
    categories = {rf.category for rf in r.risk_factors}
    assert {"embedded_content", "credential_harvest"} <= categories


def test_corpus_manifest_matches_examples():
    """Every fixture declared in the manifest must exist on disk."""
    import yaml
    manifest_path = EXAMPLES.parent / "corpus" / "manifest.yaml"
    manifest = yaml.safe_load(manifest_path.read_text())
    for fix in manifest["fixtures"]:
        path = EXAMPLES.parent / fix["file"]
        assert path.exists(), f"Missing fixture: {fix['file']}"
