# Dependency security remediation (2026-12-01)

Prepared for human review, not deployed. Addresses the supplied Snyk findings in Commonveil 0.24.26:

- CVE-2026-140009: ws 8.23.1, including the engine.io-client dependency via the root ws override.
- CVE-2026-139876: axios 1.21.0 scoped to the Base44 SDK.
- CVE-2026-41907: uuid 14.0.0 scoped to the Base44 SDK. This is a major-version override outside the SDK's declared range; the clean build and tests pass, but test authentication, reconnect and SDK operations in a real hosted staging account before release. Remove the override once a supported SDK release includes a patched version.
- CVE-2026-139995 / CVE-2026-139996: react-router-dom and react-router 7.18.7.
- GHSA-ghv9-86vm-4v8m (additional npm audit finding): cross-spawn 7.1.2.

Open: CVE-2026-138148 (picomatch). Registry inspection found 2.3.2 and 4.0.7 are the latest releases of their respective major lines; neither is a published fix. Do not force a cross-major upgrade or suppress the alert. Track upstream patch publication and audit any user-controlled filenames or paths used in glob-based exclusion checks; reject line terminators at such trust boundaries where applicable. An npm audit with zero findings does not establish Snyk clearance. A separate verified upstream backport may be considered with regression tests if needed.

Verification in an isolated copy of the exact main commit: npm ci --ignore-scripts, lint, build, 325 tests passed (9 WASM-dependent skipped), pinned Secure Net copy check, SDK/dependency import smoke check, npm audit zero reported findings. No live account testing, Snyk re-scan, release or deployment performed. Release metadata subsequently updated to 0.24.27; no tag or production release created.

## Rust advisory follow-up

GitHub run #281 passed both Node verification jobs and WebAssembly. The RustSec advisory remained a separate failure. Registry metadata now confirms patched curve25519-dalek 5.1.0, compatible ed25519-zebra 5.0.1, and non-yanked sha2 0.11.3. The corresponding lock entries and qualified references were updated using published checksums after comparing dependency and feature metadata. The existing Secure Net source revision remains pinned; no protocol APIs change.

Curve25519-dalek 4.1.3 remains in OpenMLS/HPKE and has no patched compatible 4.x release. Repository x86_64 builds select the unaffected serial backend in `.cargo/config.toml`; both Docker build stages copy that configuration into the Cargo ancestor directory. This is a temporary mitigation, not a dependency fix. Environment flags can override it, and existing binaries are not retroactively protected. Verify actual compiler flags and all locked Rust, WASM and Docker builds before release. No advisory exception or suppression. GitHub run #282 passed Rust, WebAssembly, both Node verification jobs and Docker images; only the remaining Dalek 4.1.3 advisory failed. New release metadata requires another CI run. Secure Net's corresponding changes are in https://github.com/Comutability/secure-net/pull/26.

## Consolidation of overlapping Snyk PRs

PRs #30 and #32 are included in the merge ancestry. The tested lockfile from #31 retains ws 8.23.1, React Router 7.18.7 and set-cookie-parser 2.7.3 rather than downgrading to the narrower Snyk updates. Unrelated optional development packages are preserved. No audit exceptions are added.

## Picomatch upstream backport (proposed 0.24.28)

Applies the exact two globstar substitutions from upstream commit https://github.com/micromatch/picomatch/commit/838c9d791cbd0e7c92e858f71ae38f6597416c09 to all three locked copies (2.3.2, 4.0.4, 4.0.7). The patch verifies expected original and patched SHA-256 hashes, rejects unexpected versions/source, and checks both matching paths against line terminators, normal paths, and dotfile semantics. npm postinstall, dev/build scripts and verify integrate the patch; Docker copies the script before npm ci. If another deployment system skips lifecycle scripts and directly invokes Vite, patch application must be separately verified there. The registry versions remain unchanged; scanners may still flag them, and no findings are suppressed. Remove the backport when compatible fixed upstream packages are published. No claim of protection for installations that did not apply the patch.

Validation on an isolated archive of main 249096ffd871401d9d9fcd603f94e107c708fa46: clean npm ci, npm run verify (325 pass, 9 WASM-dependent skipped, zero failures), self-hosted build and independence/bundle checks, release metadata check, production npm audit zero reported vulnerabilities. Native Rust and Docker unavailable locally; full GitHub CI and independent review required. 0.24.27 was not tagged when preparing this change; its recorded commit is the prior main snapshot, not proof of a published release. Do not run the bulk tag command or publish either version while security gates are unresolved.

## Dalek 4 removed (proposed 0.24.29)

Secure Net main 392ed9b (its pull request #29) vendors OpenMLS's basic credential on ed25519-dalek 3.
Commonveil patches that crate from the same commit and moves the Rust server to ed25519-dalek 3, so
curve25519-dalek 4.1.3 is no longer used by any build target (`cargo tree -i curve25519-dalek@4.1.3
--target all` prints nothing) and `cargo deny check advisories` passes without exceptions. The
temporary serial-backend setting is removed from `.cargo/` and both Dockerfiles. Binaries built
before this release are not retroactively changed. Needs a person's security review before merge.
