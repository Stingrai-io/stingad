# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- `check-ldap-signing` no longer sends the operator's password. Both of its
  probes used a simple bind, which put the password in clear on port 389
  and, on port 636, to any server: they ignored `--ldap-verify-cert`. The
  probes now bind with NTLM, which never sends the password, and the LDAPS
  probe uses the same TLS settings as every other command. With `--ldaps`
  or `--start-tls` the plain-LDAP signing probe is skipped, with a warning.
- A failed probe now reports the result as unknown instead of declaring the
  DC vulnerable (signing) or protected (channel binding).

## [1.0.0] - 2026-07-08

First stable release. The project is now **StingAD** (renamed from its
pre-release name) with a stable command surface and semantic-versioning
guarantees within the 1.x line.

### Added
- **DCSync** (`dcsync`) — replicate account secrets from a DC over
  MS-DRSR/DRSUAPI (native MS-RPC, sealed bind), decrypting NTLM and
  Kerberos keys inline. No Impacket or Python required.
- **Golden Ticket** (`golden`) — forge a TGT from the `krbtgt` hash for
  any principal/RID with an attacker-chosen PAC; writes a ready-to-use
  ccache and resolves the domain SID over LDAP when omitted.
- **ADCS ESC1/ESC4 exploitation** (`adcs-esc1`, `adcs-esc4`,
  `adcs-auto`) — request certificates with a spoofed SAN, not just
  detect the misconfiguration; emits a PKINIT-ready `.pfx`.
- **Authentication coercion** (`coerce`) — PetitPotam / DFSCoerce over
  MS-EFSRPC to drive a target to authenticate to a listener.
- **SMB command execution** (`smb-exec`) — run commands via the Service
  Control Manager.
- **RBCD S4U** (`rbcd-s4u`) — complete the S4U2self/S4U2proxy chain
  after an RBCD write.
- `bloodhound-collect` (export group) — emits SharpHound v5 JSON files
  (users, computers, groups, domains) and bundles them into a zip
  consumable by BloodHound CE. v1.0 ships the object graph; ACL/Aces,
  sessions, local-admin and SPN-target edges are tracked for a later
  minor release.
- `--password-stdin` and `STINGAD_PASSWORD` environment variable to
  keep credentials off `ps` and shell history.
- Cobra command groups in `--help`: Recon, Credentials, Privilege
  Escalation, Lateral, Domain Modification, Export, Utility.

### Changed
- LDAP connections now use explicit dial (10s) and request (30s)
  timeouts instead of TCP defaults.
- Shadow Credentials emit `.pfx` directly (PKCS#12 password
  `stingad`); no more `openssl pkcs12 -export` conversion step.
- Repository hygiene pass and rename to StingAD ahead of 1.0.

## [0.1.0] - 2026-05-28

Initial public release under Stingrai.io.

### Added
- Cross-platform CLI built on cobra (Linux, macOS, Windows).
- Domain enumeration: users, computers, DCs, trusts, password
  policies, fine-grained password policies, delegation
  configurations, certificate templates, LAPS, gMSA, sessions,
  shares.
- Kerberos-protocol attack primitives and ticket export utilities.
- LDAP-based domain operations (account, group, machine, password
  management).
- Resource-Based Constrained Delegation read/write/clear.
- Shadow Credentials lifecycle: check, add, list, remove, clear.
- ADCS template enumeration with ESC1/ESC2/ESC3 indicators.
- MS-SQL discovery and linked-server traversal helpers.
- SMB/LDAP signing posture checks.
- Optional sandbox-detection and jitter modes for noise control.
- JSON, CSV, and text output modes; tee-to-file logging.

### Notes
- All operations require valid credentials and authorization to
  test the target environment. See `SECURITY.md` and the
  authorization disclaimer in `README.md`.

[1.0.0]: https://github.com/stingrai-io/stingad/compare/v0.1.0...v1.0.0
[0.1.0]: https://github.com/stingrai-io/stingad/releases/tag/v0.1.0
