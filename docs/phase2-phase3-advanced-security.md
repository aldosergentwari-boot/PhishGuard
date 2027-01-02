# Phases 2–3: Advanced Security Implementation

## Delivery approach

Phases 2 and 3 are being delivered together on the `feat/phase2-phase3-advanced-security` branch. They remain separated into capability groups and will be tested independently. No experimental feature is enabled in production merely because it exists on this branch.

## Existing capabilities found in the repository

The initial repository audit found substantial Phase 2 foundations already present:

- `backend/services/domain_intelligence.py`: DNS resolution and HTTPS certificate metadata inspection, with public-IP checks.
- `backend/services/threat_intelligence.py`: RDAP domain-age checks, DNS/TLS signals, optional Google Web Risk, authorized Google Safe Browsing and URLhaus integrations, and an explicitly authorized/licensed OpenPhish feed path.
- `backend/services/redirect_resolver.py`: bounded, header-only redirect inspection with public-IP validation intended to prevent SSRF and DNS-rebinding.
- `backend/services/local_intelligence.py`: local domain/URL heuristics, allow/block lists, and brand-impersonation signals.
- `backend/services/hybrid_service.py`: combines model, local, redirect, and online threat-intelligence findings.

These are existing foundations, not a claim that every provider is configured or every real-world threat is detected. Provider authorization, credentials, availability, and coverage vary.

## Phase 2 — hardening and integration gaps

1. Audit the existing threat-intelligence and redirect paths for consistency, timeouts, cache behavior, provider failures, and safe degradation.
2. Add or strengthen tests for mixed public/private DNS answers, redirect loops, malformed Location headers, unavailable providers, and stale intelligence.
3. Make evidence provenance explicit in scan results so a provider match, DNS/TLS observation, redirect signal, and heuristic are distinguishable.
4. Ensure unavailable intelligence is never silently represented as a clean reputation result.
5. Keep external providers disabled unless their credentials and commercial-use authorization are configured.

## Phase 3 — new analysis capabilities

1. Email phishing analysis: parse uploaded or pasted message content safely; inspect sender/reply-to mismatch, authentication results when present, suspicious links, urgency and impersonation signals. Do not fetch linked content automatically.
2. QR-code URL analysis: decode QR images in a bounded, isolated processing path; pass decoded URLs through the existing URL validation and detection pipeline. Never open decoded destinations.
3. Visual phishing analysis: design a separate opt-in image-analysis path for screenshots; extract visible brand/domain mismatch signals without treating OCR or visual similarity as proof on its own.
4. Provide clear findings, limitations, and safe next steps in the UI and API.

## Security requirements

- No automatic browsing, script execution, credential submission, or page-body download as part of QR/email analysis.
- Validate file type using content, enforce strict byte and pixel limits, and reject malformed or oversized uploads.
- Treat email text, headers, QR payloads, OCR output, and remote provider responses as untrusted data.
- Keep SSRF protections on every network-capable path; user-provided URLs must not reach loopback, private, link-local, or cloud metadata addresses.
- Keep secrets in environment configuration, never in source control.
- Add tests before enabling new routes in the production UI.

## Completion criteria

- Existing Phase 2 services have explicit regression coverage and safe failure semantics.
- Email and QR analysis have documented request/response contracts, validation, unit tests, and API integration.
- Visual analysis is either implemented with a vetted local/remote provider and privacy controls, or explicitly deferred with a documented reason rather than simulated.
- Full test suite and JavaScript syntax checks pass.
- No production model replacement or deployment occurs without a separate verification step.
