# Changelog — Sekhmet Sovereign Auth & Identity Engine

All notable changes to the official pre-compiled distribution of `sekhmet` are documented in this file.

## [v0.2.0] — 2027-01-01 (Clean-Room Hardening)

### Fixed & Verified
- **Real Peer IP (`ConnectInfo<SocketAddr>`) & System Endpoint Access Control**:
  - Remote clients no longer collapse to `127.0.0.1` when `trust_forwarded_headers = false`, and `X-Forwarded-For` is honored strictly from loopback reverse proxies.
  - `/v1/system/intelligence`, `/v1/system/self-heal`, and `/v1/audit/verify` now require loopback origin or a valid `Bearer` Ed25519 JWT (`401 Unauthorized` for unauthenticated remote callers).

## [v0.2.0] — 2026-12-02

### Added & Re-Architected (`SOVEREIGN-CHANGELOG-E2E-01`)
- **`[Telemetry / CLI]` Unified `sovereign-telemetry` SST & Standardized Sovereign Help / 5-Lens CLI**:
  - *Root Cause Dissection*: Auth telemetry and CLI diagnostics lacked unified SST emission and consistent multi-format output across siblings.
  - *Architectural & Mathematical Resolution*: Integrated `sovereign-telemetry` SST engine, standardized UNIX man-page / 4-format / 5-lens CLI introspection, and compiled dual-signed 5-OS standalone binaries (`linux-x86_64`, `linux-aarch64`, `windows-x86_64`, `macos-x86_64`, `macos-aarch64`).
  - *Empirical Verification*: Cross-compiled 5-OS release matrix verified and detached GPG signed (`4E428019A109578B`).

## [v0.1.0] — 2026-11-26

### Added & Re-Architected (`SOVEREIGN-CHANGELOG-E2E-01`)
- **`[Protocol / Identity]` Sovereign Sibling Attestation Standard (`SOVEREIGN-SIBLING-01`)**:
  - *Root Cause Dissection*: In distributed edge authentication, sibling identity services across the Citadel fleet experienced perimeter rate-limiting and connection throttling during high-velocity machine token validation bursts.
  - *Architectural & Mathematical Resolution*: Integrated constant-time HMAC-SHA256 nonced challenge-response validation ($\le 60\text{s}$ replay ceiling) keyed to the RMediaTech Sovereign Lineage Watermark (`4E428019A109578B`). Sibling requests bypass rate-limiting tarpits with privileged unthrottled access.
  - *Empirical Verification*: 20/20 green adversarial tests in `tests/adversarial_sibling_sekhmet_tests.rs`.
- **Universal Multi-OS Standalone Binaries**: Pre-compiled release executables for Linux (`x86_64`, `aarch64`), Windows (`x86_64`), and macOS (`x86_64`, `aarch64`).
- **Single-Source-of-Truth (SST) Configuration (`sekhmet.yaml`)**: Built-in `sekhmet config init` and `sekhmet config validate` commands covering network bindings, token TTLs, password length policies, admin 2FA enforcement, perimeter rate limits, and tier quotas.
- **RFC-Compliant Identity & Token Custody**:
  - RFC 9106 Argon2id password hashing with constant-time dummy verification against account enumeration.
  - RFC 8032 Ed25519 asymmetric JWT signing (`alg: EdDSA`) and RFC 7517 `/.well-known/jwks.json` discovery.
  - RFC 6238 TOTP two-factor authentication and 6-digit email OTP verification gates.
- **Boundary-Locked API Keys (`skm_live_...`)**: IPv4/IPv6 bitwise CIDR prefix enforcement and wildcard domain origin validation.
- **Multi-OS Native Service Lifecycle**: `sekhmet service preview|install` supporting `systemd`, `openrc`, `freebsd`, `windows`, and `macos`.
- **Tamper-Evident Audit Chain**: Built-in `sekhmet audit` CLI and `/v1/audit/verify` endpoint.
