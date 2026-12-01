# Dependency security remediation (2026-12-01)

Prepared for human review, not deployed. Addresses the supplied Snyk findings in Commonveil 0.24.26:

- CVE-2026-140009: ws 8.23.1, including the engine.io-client dependency via the root ws override.
- CVE-2026-139876: axios 1.21.0 scoped to the Base44 SDK.
- CVE-2026-41907: uuid 14.0.0 scoped to the Base44 SDK. This is a major-version override outside the SDK's declared range; the clean build and tests pass, but test authentication, reconnect and SDK operations in a real hosted staging account before release. Remove the override once a supported SDK release includes a patched version.
- CVE-2026-139995 / CVE-2026-139996: react-router-dom and react-router 7.18.7.
- GHSA-ghv9-86vm-4v8m (additional npm audit finding): cross-spawn 7.1.2.

Open: CVE-2026-138148 (picomatch). Registry inspection found 2.3.2 and 4.0.7 are the latest releases of their respective major lines; neither is a published fix. Do not force a cross-major upgrade or suppress the alert. Track upstream patch publication and audit any user-controlled filenames or paths used in glob-based exclusion checks; reject line terminators at such trust boundaries where applicable. An npm audit with zero findings does not establish Snyk clearance. A separate verified upstream backport may be considered with regression tests if needed.

Verification in an isolated copy of the exact main commit: npm ci --ignore-scripts, lint, build, 325 tests passed (9 WASM-dependent skipped), pinned Secure Net copy check, SDK/dependency import smoke check, npm audit zero reported findings. No live account testing, Snyk re-scan, release or deployment performed. Existing release version retained for this draft; follow release procedures before publication.

## Rust advisory follow-up

GitHub run #281 passed both Node verification jobs and WebAssembly. The RustSec advisory remained a separate failure. Registry metadata now confirms patched curve25519-dalek 5.1.0, compatible ed25519-zebra 5.0.1, and non-yanked sha2 0.11.3. The corresponding lock entries and qualified references were updated using published checksums after comparing dependency and feature metadata. The existing Secure Net source revision remains pinned; no protocol APIs change.

Curve25519-dalek 4.1.3 remains in OpenMLS/HPKE and has no patched compatible 4.x release. Repository x86_64 builds select the unaffected serial backend in `.cargo/config.toml`; both Docker build stages copy that configuration into the Cargo ancestor directory. This is a temporary mitigation, not a dependency fix. Environment flags can override it, and existing binaries are not retroactively protected. Verify actual compiler flags and all locked Rust, WASM and Docker builds before release. No advisory exception or suppression. Local Cargo unavailable; updated lock resolution and Docker changes remain unverified until CI completes. Secure Net's corresponding changes are in https://github.com/Comutability/secure-net/pull/26.
