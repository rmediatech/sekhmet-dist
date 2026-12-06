# 🛡️ Security Policy — RMediaTech LLC (`sekhmet-dist`)

## Supported Versions

Only the latest active release of `sekhmet` receives active security updates and vulnerability triage.

| Release Branch | Status             |
| -------------- | ------------------ |
| Latest Release | :white_check_mark: |
| Legacy Builds  | :x:                |

## Binary & Checksum Verification

Verify every release using `SOVEREIGN_RELEASE_KEY.asc` (`4E428019A109578B`) and `SHA256SUMS.asc` before running:

```bash
gpg --import SOVEREIGN_RELEASE_KEY.asc
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

## Reporting a Vulnerability

Security, privacy, and zero-compromise sovereign autonomy are foundational to RMediaTech. We welcome responsible vulnerability disclosures from ethical hackers, security researchers, and independent engineers.

If you believe you have discovered a vulnerability, cryptographic defect, parser bypass, or denial-of-service vector:

1. **Do not open a public GitHub issue.**
2. Email your detailed findings directly to: **`security@rmediatech.com`**
3. (Optional) Encrypt your report using RMediaTech LLC's Sovereign Release GPG Key (`SOVEREIGN_RELEASE_KEY.asc`):
   - **Key ID:** `4E428019A109578B`
   - **Fingerprint:** `6BC8 DA5E 7F1B 8B49 BE5C D70A 4E42 8019 A109 578B`

### Response & Patch Commitment
* **Initial Acknowledgment:** Within 24 hours.
* **Triage & Threat Assessment:** Within 72 hours.
* **Coordinated Patch & Tagged Release:** Expedited patch release with public acknowledgment (unless anonymity is requested).
