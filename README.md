<p align="center">
  <img src="assets/sekhmet_emblem.svg" width="220" height="220" alt="Sekhmet Sovereign Emblem" />
</p>

<h1 align="center">SEKHMET (`sekhmet-dist`) — Universal Sovereign Auth & Identity Engine</h1>

<p align="center">
  <a href="https://github.com/rmediatech/sekhmet-dist/releases/tag/v0.2.0"><img src="https://img.shields.io/badge/Release-v0.2.0-brightgreen.svg" alt="Release" /></a>
  <a href="https://rmediatech.com"><img src="https://img.shields.io/badge/lineage-4E428019A109578B-00e5ff.svg" alt="Sovereign Lineage: 4E428019A109578B" /></a>
  <img src="https://img.shields.io/badge/standard-SOVEREIGN--SIBLING--01-green.svg" alt="Standard: SOVEREIGN-SIBLING-01" />
  <a href="https://rmediatech.com/downloads"><img src="https://img.shields.io/badge/Downloads-rmediatech.com%2Fdownloads-blue.svg" alt="Downloads" /></a>
  <img src="https://img.shields.io/badge/Reality%20Crucible-Empirically%20Verified-brightgreen.svg" alt="Reality Crucible" />
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20BSD-blue.svg" alt="Platform" />
  <img src="https://img.shields.io/badge/Multi--OS%20Binaries-5%20Targets-blueviolet.svg" alt="Multi-OS Binaries" />
  <img src="https://img.shields.io/badge/Standards-RFC%207519%20%7C%20RFC%208032%20%7C%20RFC%206238%20%7C%20RFC%209106-brightgreen.svg" alt="RFC Standards" />
  <a href="SOVEREIGN_RELEASE_KEY.asc"><img src="https://img.shields.io/badge/Provenance-GPG%20Signed%20(SOVEREIGN--SIGN--01)-blueviolet.svg" alt="Signed" /></a>
  <img src="https://img.shields.io/badge/Privacy-100%25%20Zero--Cloud%20Local%20Custody-success.svg" alt="Privacy" />
</p>

> **Distribution Hub:** Official Pre-Compiled Standalone Binaries & Cryptographic Verification  
> **Supported Operating Systems:** Linux (`x86_64`, `aarch64`) • Windows (`x86_64`) • macOS (`x86_64`, Apple Silicon `aarch64`) • FreeBSD  
> **Universal Stack Compatibility:** Drop-in HTTP/JSON & Ed25519 JWKS identity engine for **Node.js, PHP, Python, Go, Rust, C/C++, Desktop, and Mobile (Android/iOS)** applications.

---

## 🏛️ Mythological Lineage & Geometric Rationale

* **The Solar Lioness of Divine Power**: In ancient Egyptian theology, **Sekhmet** (*Sakhmi* — "The Powerful One") was the solar lioness goddess of war, sovereign fury, divine healing, and protector of cosmic balance (*Ma'at*). She was depicted crowned with the solar disc and the divine Uraeus cobra, capable of scorching hostile adversaries with solar fire while bestowing restorative healing upon the worthy.
* **Sovereign Architectural Role**: In our software ecosystem, **`sekhmet`** serves as the universal authentication and identity core. It fiercely defends application boundaries against brute-force intrusion, credential stuffing, and unauthorized access, while dispensing pristine cryptographic access tokens (Ed25519 JWT/JWKS, RFC 6238 TOTP, and CIDR-locked API keys) to legitimate clients.
* **Mathematical Crest Geometry**: Generated purely from mathematical parametric equations on a transparent background, the emblem features a central **Solar Disc of Ra** emitting 24 mathematical golden spiral flares ($r = a e^{b\theta}$) forming a dynamic solar lion's mane, flanked by symmetric hyperbolic Uraeus cobra crests, framed by a 72-division polar azimuth ring.

---

## 🏛️ 1. Overview

**Sekhmet** is a self-contained, zero-cloud authentication, session management, and API key custody daemon distributed as a single standalone executable. It replaces third-party cloud identity providers and heavyweight runtime containers with a single local binary that starts in milliseconds, requires zero external database servers, and speaks standard IETF RFC protocols over HTTP/JSON.

### Key Capabilities
* **Universal Language Interoperability**: Any web, desktop, or mobile application integrates via standard HTTP/JSON requests or verifies asymmetric Ed25519 JWTs locally using the `/.well-known/jwks.json` discovery endpoint.
* **Zero-Config Persistent Key Ring, Live Rotation & BYOK**: Automatically persists its Ed25519 signing key inside SQLite WAL (`skm_keystore`) across reboots, supports 0-downtime dual-slot key rotation (`sekhmet key rotate`) and Bring-Your-Own-Key import (`sekhmet key import --seed <hex>`) with cryptographic entropy validation, and silently issues `replacement_token` upgrades during `/v1/auth/introspect` so active users never experience session drops.
* **Single-Source-of-Truth (SST) Configuration (`sekhmet.yaml`)**: Customize network bindings, token lifetimes, password policies, rate-limit thresholds, and subscription tier quotas in one declarative file.
* **Built-In Multi-OS Service Installer & Uninstaller**: Install and cleanly teardown background system services across Linux (`systemd` and `OpenRC`), Windows (`Service Control Manager`), FreeBSD (`rc.d`), and macOS (`launchd`).
* **Multi-Factor, Email Verification & Password Recovery**: Native RFC 6238 TOTP two-factor authentication, 6-digit email OTP verification gates, and OTP-verified password reset (`/v1/auth/password-reset/*`) that automatically revokes stale sessions.
* **Boundary-Locked API Keys (`skm_live_...`)**: Mint and verify machine/tenant API keys locked to specific IPv4/IPv6 CIDR blocks and wildcard domain origins.
* **Autonomous Self-Learning Threat Memory & Subnet Herd Defense**: Automatically learns hostile IPs across reboots, promotes coordinated `/24` botnet subnets into automatic quarantine, learns trusted `/24` login baselines per user (`unseen_subnet_anomaly` detection), and immunizes trusted user subnets against distributed credential-stuffing lockout DoS.
* **Autonomous Self-Healing & Forensic Quarantine**: Self-heals legacy schema constraints on boot, auto-graduates expired `retiring_ed25519` keys after their grace window, and isolates + re-anchors corrupted Merkle audit rows into `skm_forensic_quarantine` (`sekhmet heal` / `POST /v1/system/self-heal`).
* **Tamper-Evident Audit Verification & WAL Maintenance**: Built-in cryptographic hash-chain auditing (`sekhmet audit`) and automated session pruning/WAL checkpointing (`sekhmet maintenance`).

---

## 📦 2. Pre-Compiled Binary Matrix & Download Portal

Verified standalone binaries are distributed directly through the **[RMediaTech Sovereign Binary Vault](https://rmediatech.com/downloads)**:

| Target Operating System | Architecture | Checksum (SHA-256) | Vault Download |
| :--- | :--- | :--- | :--- |
| **Linux (Static Musl)** | `x86_64` | `63b23e973742f770a088419a187dff4e49b6a23a6e37a4d30f06636c7fca113a` | [Download (4.5 MB)](https://rmediatech.com/bin/sekhmet) |
| **Linux (ARM64 Static)** | `aarch64` | `cbe8d4312318e73943c834000974a48b5bf9af9a452eeb9c7b61e49dacd6a726` | [Download (4.2 MB)](https://rmediatech.com/bin/sekhmet?arch=aarch64) |
| **Windows (Standalone PE)** | `x86_64` | `3a357a7a25a74bd99dd38cc317ca48136d1734acd2c2c9d59f49f61b6e8e8a42` | [Download (5.8 MB)](https://rmediatech.com/bin/sekhmet.exe) |
| **macOS (Intel)** | `x86_64` | `7a0368d8c82fe1edf9cd2ebd2bc9ef1e2749f811f2eb2b1787cde25a18a0b321` | [Download (5.4 MB)](https://rmediatech.com/bin/sekhmet-darwin-x86_64) |
| **macOS (Apple Silicon)** | `aarch64` | `1e13ccae4bace3b13a540260ce7215880abb4680464cc29d56e5884ccfefe042` | [Download (5.3 MB)](https://rmediatech.com/bin/sekhmet-darwin-arm64) |

### Direct Download & Installation (Linux, Windows & macOS)
```bash
# Linux (x86_64 — swap to linux-aarch64 for ARM64)
curl -sSL https://github.com/rmediatech/sekhmet-dist/releases/download/v0.2.0/sekhmet-v0.2.0-linux-x86_64 -o sekhmet
chmod +x sekhmet
```

```powershell
# Windows (x86_64 Standalone PE — PowerShell)
Invoke-WebRequest -Uri "https://github.com/rmediatech/sekhmet-dist/releases/download/v0.2.0/sekhmet-v0.2.0-windows-x86_64.exe" -OutFile "sekhmet.exe"
Get-FileHash .\sekhmet.exe -Algorithm SHA256
```

```bash
# macOS (Apple Silicon — swap to macos-x86_64 for Intel)
curl -sSL https://github.com/rmediatech/sekhmet-dist/releases/download/v0.2.0/sekhmet-v0.2.0-macos-aarch64 -o sekhmet
chmod +x sekhmet
xattr -d com.apple.quarantine sekhmet 2>/dev/null || true
```

### Cryptographic Verification (`SOVEREIGN-SIGN-01`)
All releases are cryptographically sealed by `Rick Walker (Sovereign Release Signing Key) <rick@rmediatech.com>` (Key ID: `4E428019A109578B`):

```bash
# 1. Import the Sovereign Release Public Key
curl -sSL https://github.com/rmediatech/sekhmet-dist/releases/download/v0.2.0/SOVEREIGN_RELEASE_KEY.asc | gpg --import

# 2. Verify the Master Checksum Manifest Signature
gpg --verify SHA256SUMS.asc SHA256SUMS

# 3. Verify Binary Integrity
sha256sum -c SHA256SUMS
```

---

## 🚀 3. Quick Start & Service Installation

### Step 1: Generate & Validate SST Configuration (`sekhmet.yaml`)
```bash
# Linux / macOS
./sekhmet config init --out ./sekhmet.yaml
./sekhmet config validate --config ./sekhmet.yaml
```

```powershell
# Windows (PowerShell)
.\sekhmet.exe config init --out .\sekhmet.yaml
.\sekhmet.exe config validate --config .\sekhmet.yaml
```

### Step 2: Run Interactively or Install as an OS Service
```bash
# Run directly in the foreground (Linux / macOS)
./sekhmet serve --config ./sekhmet.yaml

# Preview, install, or uninstall native OS service (systemd | openrc | freebsd | macos)
./sekhmet service preview --config ./sekhmet.yaml --os systemd
sudo ./sekhmet service install --config ./sekhmet.yaml --os systemd
sudo ./sekhmet service uninstall --config ./sekhmet.yaml --os systemd
```

```powershell
# Run directly in the foreground (Windows PowerShell)
.\sekhmet.exe serve --config .\sekhmet.yaml

# Install or uninstall native Windows Service (run as Administrator)
.\sekhmet.exe service preview --config .\sekhmet.yaml --os windows
.\sekhmet.exe service install --config .\sekhmet.yaml --os windows
.\sekhmet.exe service uninstall --config .\sekhmet.yaml --os windows
```

# Zero-Downtime Ed25519 Key Ring Management (Status, Rotate, or Bring-Your-Own-Key Import)
sekhmet key status --config ./sekhmet.yaml
sekhmet key rotate --config ./sekhmet.yaml
sekhmet key import --config ./sekhmet.yaml --seed <64-char-hex-seed>

# Autonomous Self-Healing, Learned Threat Intelligence, Merkle Audit & WAL Maintenance
sekhmet heal --config ./sekhmet.yaml
sekhmet intel --config ./sekhmet.yaml
sekhmet audit --config ./sekhmet.yaml
sekhmet maintenance --config ./sekhmet.yaml
```

---

## 🔌 4. Language-Agnostic HTTP/JSON API Reference

Once running (default `http://127.0.0.1:4410`), any application stack can call these endpoints directly:

| Endpoint | Method | Purpose |
| :--- | :--- | :--- |
| `/healthz` | `GET` | Liveness and configured issuer status |
| `/.well-known/jwks.json` | `GET` | RFC 7517 Ed25519 public key discovery (`OKP` / `EdDSA`, publishes both `primary` & `retiring` keys) |
| `/v1/tenants` | `POST` | Register an application tenant (`community`, `starter`, `business`, `profleet`) |
| `/v1/tenants/subscription` | `POST` | Update tenant tier or active/suspended status |
| `/v1/auth/register` | `POST` | Register a user account (with optional RFC 6238 TOTP secret) |
| `/v1/auth/verify-email` | `POST` | Verify 6-digit email OTP code |
| `/v1/auth/login` | `POST` | Authenticate credentials (+ optional TOTP), evaluate learned `/24` baseline, and issue Ed25519 JWT |
| `/v1/auth/introspect` | `POST` | Verify JWT signature, expiration, tenant binding, and silently issue `replacement_token` if key rotated |
| `/v1/auth/revoke` | `POST` | Immediately revoke an active session `jti` |
| `/v1/auth/password-reset/request` | `POST` | Generate a 6-digit password reset OTP for an account |
| `/v1/auth/password-reset/confirm` | `POST` | Verify reset OTP, update Argon2id password hash, and revoke all prior sessions |
| `/v1/keys/mint` | `POST` | Mint a `skm_live_...` API key with optional IPv4/IPv6 CIDR & domain locks |
| `/v1/keys/verify` | `POST` | Verify an API key against caller IP and domain origin |
| `/v1/audit/verify` | `GET` | Cryptographically verify the entire tamper-evident audit chain |
| `/v1/system/self-heal` | `POST` | Run autonomous self-healing sweep (schema, keystore, retiring key graduation, Merkle re-anchoring) |
| `/v1/system/intelligence` | `GET` | Inspect learned threat quarantines, `/24` botnet promotions, user baselines, and forensic events |

See [`docs/01_EMPIRICAL_VERIFICATION_AND_API_GUIDE.md`](docs/01_EMPIRICAL_VERIFICATION_AND_API_GUIDE.md) for copy-paste integration examples in **Node.js, PHP, Python, Go, and cURL**.

---

## 🤝 Universal Sovereign Sibling Bloodline (`SOVEREIGN-SIBLING-01`)

Every compiled `sekhmet` binary embeds the immutable Sovereign Lineage Watermark (`4E428019A109578B`) and canary token preimage. When sibling solutions (`phylax`, `propylea`, `vigil`, `optic`, `bastion`, `vox`, `conduit`) mint tokens or request tenant verification:

* **Authenticated Bloodline Minting**: Sibling processes execute a constant-time HMAC-SHA256 handshake ($\le 60$s anti-replay window) unlocking zero-tarpit internal token validation and unrestricted admin endpoints.
* **Autonomous Fleet Governance**: Governed locally and across nodes via [`sovereign-sibling`](../sovereign-sibling) and the `sibling` CLI for instant node authorization, quarantine, or revocation.

---

## 🧪 The Tri-Dimensional Reality Crucible (`SOVEREIGN-REALITY-3D-01`)

> *"A crucible is where raw metal enters the white-hot furnace to burn away every single impurity until only pure, unbreakable gold remains."*

We permanently reject superficial mocks. `sekhmet` is tempered across a **Tri-Dimensional Reality Crucible**:

1. **Dimension 1: The Golden Path & Frictionless Auth Conformance**:
   - Sub-millisecond Ed25519 asymmetric JWT signing and RFC 7517 JWKS discovery without runtime vtable overhead.
   - 0-downtime dual-slot key rotation (`primary` & `retiring`) with transparent silent session upgrades so users never get logged out.
2. **Dimension 2: The Adversarial Red Crucible (Credential Stuffing & Anomaly Defense)**:
   - Evaluated against live weaponized attack batteries: distributed botnet credential stuffing, learned `/24` subnet quarantine, and timing-equalized Argon2id dummy cycles for non-existent users to prevent account enumeration.
3. **Dimension 3: Ambient Environmental Chaos & Cross-OS Service Lifecycle**:
   - Self-healing schema migrations, automated WAL maintenance, and self-installing/self-uninstalling system services across Linux (`systemd`/`OpenRC`), Windows (`SCM`), macOS (`launchd`), and FreeBSD (`rc.d`).

```bash
# Verify cryptographic provenance canary via Aletheia
$ aletheia scan /path/to/sekhmet

# Verify detached OpenPGP signature
$ gpg --verify sekhmet.asc sekhmet
```

---

## 📄 License

Copyright © 2026 RMediaTech LLC. All rights reserved. Distributed under the RMediaTech Sovereign Binary Distribution License.
