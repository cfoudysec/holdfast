# Security and responsible use

## What this repository contains

Holdfast includes functional adversarial test fixtures under `examples/`. These are real malicious SVG patterns — not pseudocode, not redacted, not safe-by-construction. The techniques they demonstrate (credential keystroke capture, foreignObject phishing forms, base64-encoded payload obfuscation, prompt injection in extracted analyzer fields) are observed in active phishing campaigns.

External references in the fixtures point to `attacker.example` (a reserved [RFC 2606](https://datatracker.ietf.org/doc/html/rfc2606) domain that does not resolve), so the fixtures are inert when opened. The harm vector is reuse — copying these patterns and pointing them at real infrastructure makes them weapons.

## Intended use

The corpus exists to test the robustness of Holdfast's own analyzer and narrator under adversarial input. Specifically:

- Running the fixtures through `SVGAnalyzer` to verify deterministic detection coverage.
- Running the analyzer output through `Narrator` to measure whether LLM providers hold the trust boundary against prompt injection in extracted fields.
- Adding new fixtures that extend either of the above on systems you own or have authorization to test.

## Out of scope

Do not use the fixtures, the patterns they contain, or modifications of them against:

- Email gateways, EDR products, AI security tools, or any service you do not own or operate.
- Bug bounty targets unless the program's scope explicitly authorizes adversarial AI/ML testing.
- Production analysis pipelines belonging to third parties.

Submitting a fixture-derived sample to a service like VirusTotal effectively publishes it; do so only with intent.

## Reporting issues

If you find a vulnerability in Holdfast itself — for example, an analyzer bypass, a prompt that leaks the system prompt, or a way to make the narrator output unsafe content — open a private advisory on the repository rather than a public issue.
