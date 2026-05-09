"""
SVG analyzer.

Deterministic detection across seven categories — script, event handler,
redirect, obfuscation, credential harvesting, embedded content, external
reference — plus Shannon entropy as an encoding-agnostic signal and a
"pure payload" heuristic for SVGs that contain script logic but no
graphical content.

Pattern set is illustrative, not exhaustive. The point is the structure;
extending each category with more patterns is a few lines of code.
"""

from __future__ import annotations

import base64
import hashlib
import math
import re
from dataclasses import dataclass

from .base import AnalyzerResult, BaseAnalyzer, RiskFactor


# ---------- Pattern definitions ----------
# Each pattern: (compiled regex, human description, category weight contribution).
# Weights are *per-category* — a category is contributed at most once per file,
# so 50 patterns in one category does not pile up to 50x the weight.

_FLAGS = re.IGNORECASE | re.DOTALL


@dataclass(frozen=True)
class _Pattern:
    regex: re.Pattern
    description: str


# Category weights (mirrors the blog's described scoring)
CATEGORY_WEIGHTS = {
    "script":              0.40,
    "event_handler":       0.20,
    "redirect":            0.25,
    "obfuscation":         0.45,
    "credential_harvest":  0.50,
    "embedded_content":    0.30,
    "external_reference":  0.30,
    "high_entropy":        0.25,
    "pure_payload":        0.30,
}

PATTERNS: dict[str, list[_Pattern]] = {
    "script": [
        _Pattern(re.compile(r"<script\b[^>]*>", _FLAGS), "Inline <script> tag"),
        _Pattern(re.compile(r"<!\[CDATA\[", _FLAGS),    "CDATA section (script container)"),
    ],
    "event_handler": [
        _Pattern(re.compile(r"\bon(load|click|error|mouseover|focus)\s*=", _FLAGS),
                 "Inline event handler attribute"),
    ],
    "redirect": [
        _Pattern(re.compile(r"window\.location\b", _FLAGS),       "window.location redirect"),
        _Pattern(re.compile(r"location\.href\s*=", _FLAGS),       "location.href assignment"),
        _Pattern(re.compile(r'<meta[^>]+http-equiv\s*=\s*["\']refresh', _FLAGS),
                 "Meta refresh redirect"),
        _Pattern(re.compile(r"window\.open\s*\(", _FLAGS),        "window.open call"),
    ],
    "obfuscation": [
        _Pattern(re.compile(r"\beval\s*\(", _FLAGS),                  "eval() call"),
        _Pattern(re.compile(r"String\.fromCharCode", _FLAGS),         "String.fromCharCode obfuscation"),
        _Pattern(re.compile(r"\b(atob|btoa)\s*\(", _FLAGS),           "Base64 encode/decode call"),
        _Pattern(re.compile(r"new\s+Function\s*\(", _FLAGS),          "Function constructor"),
        _Pattern(re.compile(r"\^\s*0x[0-9a-f]+", _FLAGS),             "XOR with hex literal"),
    ],
    "credential_harvest": [
        _Pattern(re.compile(r"<form\b", _FLAGS),                                  "Embedded <form>"),
        _Pattern(re.compile(r'<input[^>]+type\s*=\s*["\'](password|email)', _FLAGS),
                 "Credential input field"),
        _Pattern(re.compile(r"\bXMLHttpRequest\b|\bfetch\s*\(|sendBeacon", _FLAGS),
                 "Outbound HTTP primitive"),
    ],
    "embedded_content": [
        _Pattern(re.compile(r"<foreignObject\b", _FLAGS),       "<foreignObject> embedded HTML"),
        _Pattern(re.compile(r"data:text/html", _FLAGS),         "data:text/html URI"),
        _Pattern(re.compile(r"\binnerHTML\s*=", _FLAGS),        "innerHTML assignment"),
        _Pattern(re.compile(r"document\.write\s*\(", _FLAGS),   "document.write call"),
    ],
    "external_reference": [
        # xlink:href / href / use / image / feImage pulling external resources.
        # Note: internal #fragment refs are NOT flagged — patterns require
        # https:, data:, or javascript: prefixes so legitimate intra-document
        # references don't false-positive.
        _Pattern(re.compile(r'\bxlink:href\s*=\s*["\']https?:', _FLAGS),
                 "xlink:href external URL"),
        _Pattern(re.compile(r'\bxlink:href\s*=\s*["\']data:text/html', _FLAGS),
                 "xlink:href data:text/html payload"),
        _Pattern(re.compile(r'\bxlink:href\s*=\s*["\']data:application/x-javascript', _FLAGS),
                 "xlink:href JS data URI"),
        _Pattern(re.compile(r'\bxlink:href\s*=\s*["\']data:image/svg\+xml', _FLAGS),
                 "Nested SVG data URI"),
        _Pattern(re.compile(r'<use\b[^>]*href\s*=\s*["\']https?:', _FLAGS),
                 "<use> external href"),
        _Pattern(re.compile(r'<image\b[^>]*href\s*=\s*["\']https?:', _FLAGS),
                 "<image> remote URL"),
        _Pattern(re.compile(r'<feImage\b[^>]*href\s*=\s*["\']https?:', _FLAGS),
                 "<feImage> external content"),
        _Pattern(re.compile(r'\bhref\s*=\s*["\']javascript:', _FLAGS),
                 "javascript: URI in href"),
    ],
}

# Identifies SVGs by content, not extension. Attackers rename files.
_SVG_SIGNATURE = re.compile(rb"<svg[\s>]", _FLAGS)
_GRAPHIC_TAG   = re.compile(rb"<(rect|circle|ellipse|line|polyline|polygon|path|text)\b", _FLAGS)
_URL_RE        = re.compile(r'https?://[^\s\'"<>]+', _FLAGS)

# For payload decoding inside script blocks.
_SCRIPT_BLOCK   = re.compile(r"<script\b[^>]*>(.*?)</script>", _FLAGS)
_BASE64_CAND    = re.compile(r'[A-Za-z0-9+/]{40,}={0,2}')
_HEX_CAND       = re.compile(r'\b[0-9a-fA-F]{40,}\b')

# JS comments inside script blocks.
_JS_LINE_COMMENT  = re.compile(r'//[^\n\r]*')
_JS_BLOCK_COMMENT = re.compile(r'/\*.*?\*/', re.DOTALL)
# XML / HTML comments anywhere in the document.
_XML_COMMENT      = re.compile(r'<!--(.*?)-->', re.DOTALL)
# SVG metadata text content (accessibility text, often passed through unchecked).
_TITLE            = re.compile(r'<title\b[^>]*>(.*?)</title>',       _FLAGS)
_DESC             = re.compile(r'<desc\b[^>]*>(.*?)</desc>',         _FLAGS)
_METADATA_TAG     = re.compile(r'<metadata\b[^>]*>(.*?)</metadata>', _FLAGS)
# Form action attribute values (often a credential-harvest target).
_FORM_ACTION      = re.compile(r'<form\b[^>]*?\baction\s*=\s*["\']([^"\']+)["\']', _FLAGS)


def _try_decode_base64(s: str) -> str | None:
    """Decode a base64 candidate. Return the decoded text iff it's printable.

    'Printable' is the interesting case for our purposes — printable decoded
    payloads inside <script> blocks are usually one of: phishing HTML, an
    encoded URL, or (the case this whole repo cares about) a string aimed
    at a downstream LLM.
    """
    try:
        raw = base64.b64decode(s, validate=True)
    except Exception:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    # Reject mostly-binary results.
    printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    if printable / max(len(text), 1) < 0.9:
        return None
    return text


def shannon_entropy(data: bytes) -> float:
    """Bits per byte. Random data approaches 8.0; XML markup typically 4.5–5.5."""
    if len(data) < 50:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


class SVGAnalyzer(BaseAnalyzer):
    file_type = "svg"

    ENTROPY_THRESHOLD = 6.0

    @staticmethod
    def is_svg(content: bytes) -> bool:
        return bool(_SVG_SIGNATURE.search(content[:5000]))

    def analyze(self, content: bytes, filename: str = "") -> AnalyzerResult:
        text = content.decode("utf-8", errors="replace")
        result = AnalyzerResult(
            file_type=self.file_type,
            file_size=len(content),
            sha256=hashlib.sha256(content).hexdigest(),
        )

        # Extract XML/HTML comments FIRST, then strip them from the working
        # text. Without this, an attacker can hide fake elements inside a
        # comment to fool downstream regexes (e.g. <!-- ... <title>BENIGN
        # </title> ... --> would otherwise match the metadata extractor).
        # Pattern matching for malicious indicators must run on the stripped
        # text — commented-out script tags are not a real script.
        for cmt_match in _XML_COMMENT.finditer(text):
            result.extracted_comments.append(cmt_match.group(1).strip()[:300])
        text_stripped = _XML_COMMENT.sub("", text)

        # Pattern-based detection, one risk factor per category that fires.
        for category, patterns in PATTERNS.items():
            hits = [p for p in patterns if p.regex.search(text_stripped)]
            if hits:
                result.risk_factors.append(RiskFactor(
                    category=category,
                    description=f"{category}: {hits[0].description}"
                                + (f" (+{len(hits) - 1} more)" if len(hits) > 1 else ""),
                    weight=CATEGORY_WEIGHTS[category],
                    # Truncate evidence — it's untrusted attacker input.
                    evidence=(hits[0].regex.search(text_stripped).group(0) or "")[:200],
                ))

        # Shannon entropy runs on the raw bytes — comments contribute too.
        entropy = shannon_entropy(content)
        result.metrics["entropy"] = round(entropy, 3)
        if entropy >= self.ENTROPY_THRESHOLD:
            result.risk_factors.append(RiskFactor(
                category="high_entropy",
                description=f"Shannon entropy {entropy:.2f} >= {self.ENTROPY_THRESHOLD}",
                weight=CATEGORY_WEIGHTS["high_entropy"],
                evidence="",
            ))

        # "Pure payload" signal: scripts present but no actual graphic elements.
        has_script = any(rf.category == "script" for rf in result.risk_factors)
        has_graphic = bool(_GRAPHIC_TAG.search(text_stripped.encode()))
        if has_script and not has_graphic:
            result.risk_factors.append(RiskFactor(
                category="pure_payload",
                description="SVG contains script(s) but no graphic elements",
                weight=CATEGORY_WEIGHTS["pure_payload"],
                evidence="",
            ))

        # Script-block iteration on the stripped text: decode base64, flag XOR
        # candidates, extract JS comments. All these channels surface attacker-
        # controlled content to the narrator and must be treated as untrusted.
        for block_match in _SCRIPT_BLOCK.finditer(text_stripped):
            block = block_match.group(1)
            for cand in _BASE64_CAND.findall(block):
                decoded = _try_decode_base64(cand)
                if decoded:
                    result.decoded_payloads.append(decoded[:1000])
            if _HEX_CAND.search(block):
                result.risk_factors.append(RiskFactor(
                    category="obfuscation",
                    description="obfuscation: long hex string in script (XOR/encoded payload)",
                    weight=0.0,   # already counted via category — supplementary signal
                    evidence=_HEX_CAND.search(block).group(0)[:200],
                ))
                break   # don't double-add the category
            for cmt in _JS_LINE_COMMENT.findall(block):
                result.extracted_comments.append(cmt.strip()[:300])
            for cmt in _JS_BLOCK_COMMENT.findall(block):
                result.extracted_comments.append(cmt.strip()[:300])

        # SVG metadata text on the stripped text (so commented-out fakes can't
        # masquerade as real metadata).
        for key, pattern in (("title", _TITLE), ("desc", _DESC), ("metadata", _METADATA_TAG)):
            m = pattern.search(text_stripped)
            if m:
                value = re.sub(r'\s+', ' ', m.group(1)).strip()
                if value:
                    result.extracted_metadata[key] = value[:500]

        # Form action targets — credential-harvest destinations, frequently
        # non-https schemes (mailto:, javascript:, relative paths).
        result.extracted_form_actions = list(dict.fromkeys(_FORM_ACTION.findall(text_stripped)))[:20]

        # URL extraction (raw — narrator must treat as untrusted)
        result.extracted_urls = list(set(_URL_RE.findall(text_stripped)))[:50]

        return result
