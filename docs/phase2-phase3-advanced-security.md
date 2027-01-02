# Phases 2–3: Advanced Security Delivery

## Delivery status

The combined Phase 2/3 implementation is on `feat/phase2-phase3-advanced-security`. It is isolated from production and must pass CI and review before merge or deployment.

## Phase 2 — threat intelligence foundations and hardening

The repository already contains and integrates the following layers:

- DNS resolution and HTTPS certificate metadata inspection in `backend/services/domain_intelligence.py`.
- RDAP domain-age signals and optional external reputation sources in `backend/services/threat_intelligence.py`.
- Bounded header-only redirect inspection in `backend/services/redirect_resolver.py`. Redirect targets are checked against public IP resolution and are not followed by a browser.
- Local allow/block lists, URL heuristics and brand impersonation in `backend/services/local_intelligence.py`.
- Evidence fusion in `backend/services/hybrid_service.py`.

External providers remain conditional on valid credentials, authorization and configuration. An unavailable provider must not be described as a clean reputation verdict. Existing tests cover threat provider behavior, redirect safety and domain intelligence.

## Phase 3 — available analysis features

### Email phishing analysis

- API: `POST /api/security/email/analyze`
- JSON body: `{"message":"<raw RFC 5322 email text>" }`
- Checks sender/Reply-To domain mismatch, SPF/DKIM/DMARC failures when authentication results are included, urgency language, and URL characteristics.
- It parses supplied content only. It does not open links, fetch remote content or execute HTML.
- Returns a heuristic verdict, risk score, evidence signals, link findings and limitations.

### QR-code phishing analysis

- API: `POST /api/security/qr/analyze`
- Multipart field: `image`
- Accepts image bytes that decode as PNG, JPEG or WebP, with a 2 MB byte limit and 12-megapixel decoded-image limit.
- Decodes the QR payload and validates/analyzes supported web URLs through the existing hybrid URL detection pipeline.
- Never opens the decoded destination. Non-URL QR payloads are returned as suspicious/unsupported content, not as safe.
- UI controls are available on the URL Scanner page.

## Visual phishing analysis — deliberately deferred

Screenshot-based brand/logo similarity and OCR-assisted visual phishing detection are not claimed as implemented. The repository currently has no vetted OCR/vision provider, model artifact, provider credentials, privacy contract or calibrated validation dataset for this feature. Adding a placeholder that labels screenshots as safe or phishing would create misleading security results. This feature needs a separately selected provider or self-hosted model, explicit image-retention/privacy controls, and a labeled benchmark before it can be enabled.

## Security boundaries

- Email and QR endpoints use the existing per-IP and per-identity scan rate limiter.
- Upload bytes and decoded pixel dimensions are bounded.
- Email content, QR payloads and provider responses are untrusted input.
- No email/QR link is opened automatically.
- Existing SSRF protections remain in force for network-capable redirect and intelligence services.
- Secrets must remain in environment configuration, never in source control.

## Release checklist

- [ ] Latest GitHub Actions run passes all Python tests and JavaScript syntax checks.
- [ ] Review API behavior and rate limits.
- [ ] Verify OpenCV installation on the Render build image.
- [ ] Add visual analysis only after provider/model and privacy controls are selected.
- [ ] Merge and deploy only after review; this branch does not auto-promote the experimental Phase 1 model.
