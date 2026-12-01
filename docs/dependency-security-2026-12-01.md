# Dependency security remediation (2026-12-01)

Prepared for human review, not deployed. Addresses the supplied Snyk findings in Commonveil 0.24.26:

- CVE-2026-140009: ws 8.23.1, including the engine.io-client dependency via the root ws override.
- CVE-2026-139876: axios 1.21.0 scoped to the Base44 SDK.
- CVE-2026-41907: uuid 14.0.0 scoped to the Base44 SDK. This is a major-version override outside the SDK's declared range; the clean build and tests pass, but test authentication, reconnect and SDK operations in a real hosted staging account before release. Remove the override once a supported SDK release includes a patched version.
- CVE-2026-139995 / CVE-2026-139996: react-router-dom and react-router 7.18.7.
- GHSA-ghv9-86vm-4v8m (additional npm audit finding): cross-spawn 7.1.2.

Open: CVE-2026-138148 (picomatch). Registry inspection found 2.3.2 and 4.0.7 are the latest releases of their respective major lines; neither is a published fix. Do not force a cross-major upgrade or suppress the alert. Track upstream patch publication and audit any user-controlled filenames or paths used in glob-based exclusion checks; reject line terminators at such trust boundaries where applicable. An npm audit with zero findings does not establish Snyk clearance. A separate verified upstream backport may be considered with regression tests if needed.

Verification in an isolated copy of the exact main commit: npm ci --ignore-scripts, lint, build, 325 tests passed (9 WASM-dependent skipped), pinned Secure Net copy check, SDK/dependency import smoke check, npm audit zero reported findings. No live account testing, Snyk re-scan, release or deployment performed. Existing release version retained for this draft; follow release procedures before publication.
