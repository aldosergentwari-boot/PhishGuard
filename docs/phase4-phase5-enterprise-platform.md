# Phase 4–5: Enterprise platform foundation

This branch starts the enterprise platform work without changing the existing public scanner or promoting any model.

## Implemented in this increment

### Phase 4 — Developer API foundation
- Account-scoped API credentials with the `pg_live_` prefix.
- SHA-256 digests are stored; the raw key is returned only at creation time.
- Fixed least-privilege `scan:create` scope for this first API version.
- Key expiry options of 30, 90 or 365 days, plus owner-scoped listing and revocation.
- Versioned `POST /api/v1/scan` endpoint using the existing URL validation, hybrid detection, quota and scan-history services.
- Management operations require a verified signed-in account and CSRF protection.
- API requests use bearer authentication and do not use browser-session CSRF tokens.

### Phase 5 — Governance and service assurance foundation
- Privacy-minimized API event records contain key/account IDs, event type, status, request ID and timestamp.
- No submitted URL, email content, QR image, bearer token or response body is written to the API audit table.
- `GET /api/developer/usage` exposes a 30-day aggregate and recent event metadata.
- Key ownership is account-scoped; a key cannot list or revoke another account's keys.

## API contracts

- `GET /api/developer/keys` — list key metadata (never returns secret material).
- `POST /api/developer/keys` — JSON `{"name":"CI integration","expires_in_days":90}`; returns the raw key once.
- `DELETE /api/developer/keys/{id}` — revoke an owned key.
- `GET /api/developer/usage` — recent API event summary.
- `POST /api/v1/scan` — bearer-authenticated JSON `{"url":"https://example.com","mode":"online"}`. Mode is optional and follows the existing scan API default.

Example:

```http
Authorization: Bearer pg_live_<secret>
Content-Type: application/json

{"url":"https://example.com","mode":"online"}
```

## Important limitations / remaining work

This is a foundation, not a complete enterprise offering:
- The first tenant boundary is one PhishGuard account. Organization/workspace membership, cross-user tenant administration and tenant-level policy configuration are not yet implemented.
- Webhooks, signed delivery, idempotency keys, async jobs, SIEM/SOAR connectors and customer-specific quotas remain to be built.
- SSO, MFA enforcement, granular RBAC, audit export, retention controls, monitoring/alerting and tested backup/disaster recovery remain to be built.
- The endpoint currently reuses the existing scan quota and synchronous hybrid pipeline. It is not a separate enterprise SLA.
- Commercial redistribution rights for external intelligence providers must be reviewed before offering the API commercially.
- No deployment or production activation is performed by this branch.

## Validation plan
- Test key creation, one-time disclosure, expiry/revocation, cross-account access denial and CSRF.
- Test bearer authentication, scope checks, URL validation, quota enforcement and use of the existing detection pipeline.
- Run the complete Python suite and JavaScript syntax checks in GitHub Actions.
- Review PostgreSQL as well as SQLite behavior before production use.
