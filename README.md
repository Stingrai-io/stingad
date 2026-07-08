# StingAD

[![ci](https://github.com/stingrai-io/stingad/actions/workflows/ci.yml/badge.svg)](https://github.com/stingrai-io/stingad/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/stingrai-io/stingad?include_prereleases&sort=semver)](https://github.com/stingrai-io/stingad/releases)
[![go report](https://goreportcard.com/badge/github.com/stingrai-io/stingad)](https://goreportcard.com/report/github.com/stingrai-io/stingad)
[![go version](https://img.shields.io/github/go-mod/go-version/stingrai-io/stingad)](https://go.dev/)
[![license](https://img.shields.io/github/license/stingrai-io/stingad)](LICENSE)

```
  ███████╗████████╗██╗███╗   ██╗ ██████╗  █████╗ ██████╗
  ██╔════╝╚══██╔══╝██║████╗  ██║██╔════╝ ██╔══██╗██╔══██╗
  ███████╗   ██║   ██║██╔██╗ ██║██║  ███╗███████║██║  ██║
  ╚════██║   ██║   ██║██║╚██╗██║██║   ██║██╔══██║██║  ██║
  ███████║   ██║   ██║██║ ╚████║╚██████╔╝██║  ██║██████╔╝
  ╚══════╝   ╚═╝   ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝  ╚═╝╚═════╝
```

**StingAD** is a Go-based Active Directory assessment toolkit
maintained by [Stingrai.io](https://stingrai.io). It bundles the
day-to-day enumeration and authentication operations our consultants
need into a single static binary that runs the same on Linux, macOS,
and Windows.

> StingAD is intended for **authorized security assessments only**.
> See [SECURITY.md](SECURITY.md) and [LICENSE](LICENSE) for the full
> terms. By running this software you affirm you have written
> authorization to assess the target environment.

---

## Why

Most existing AD tooling is written in Python or C#, which means
operator boxes need a runtime, dependencies, or a specific OS.
StingAD compiles to a ~10 MB static binary that you `scp` and run.
The capability surface matches what you would otherwise stitch
together from impacket + Rubeus-equivalents, with a consistent CLI
and machine-readable output (`-o json` / `-o csv`).

## Highlights

- Single static binary, no runtime, no `pip install`.
- 70+ commands grouped by domain area (enumeration, Kerberos, LDAP
  operations, RBCD, Shadow Credentials, ADCS, DCSync, Golden Ticket,
  coercion, SMB, MSSQL).
- Domain-joined Windows builds support automatic Kerberos
  authentication via SSPI (see [docs/build-windows.md](docs/build-windows.md)).
- Text, JSON, or CSV output for every command.
- Built-in safety nets on noisy operations (lockout-aware spraying,
  pre-flight checks, restore-on-completion for SPN abuse, etc.).

## Install

### From a release

Grab the binary for your platform from
[Releases](https://github.com/stingrai-io/stingad/releases) and put
it on your `$PATH`.

### From source

Prerequisites: **Go 1.25+** and `git`. Nothing else — StingAD builds
to a single statically-linked binary with no runtime dependencies, so
whatever you compile just runs.

```bash
git clone https://github.com/stingrai-io/stingad.git
cd stingad
make build              # builds ./stingad for your current OS/arch
./stingad version
```

No `make`? Build directly:

```bash
go build -o stingad ./cmd/stingad
```

**Cross-compile** for any target from any host — Go needs no C
toolchain for the static build (`CGO_ENABLED=0`):

```bash
# Linux (x86-64)
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -o stingad-linux    ./cmd/stingad
# macOS (Intel / Apple Silicon)
CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -o stingad-macos    ./cmd/stingad
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -o stingad-macos-arm ./cmd/stingad
# Windows (x86-64)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o stingad.exe      ./cmd/stingad
```

`make build-all` produces the Linux/macOS/Windows set in one step.

**Run it** the same way on every platform — it's one file, copy it
over and go:

```bash
./stingad          -d corp.local -c 10.10.10.10 -u alice -p 'P@ssw0rd' domain-info   # Linux/macOS
.\stingad.exe      -d corp.local -c 10.10.10.10 -u alice -p 'P@ssw0rd' domain-info   # Windows
```

On a domain-joined Windows box you can build with SSPI to skip
`-u/-p` and use the current user's Kerberos ticket — see
[docs/build-windows.md](docs/build-windows.md).

## Quick Start

```bash
# Domain-joined machine (auto-detected on Windows SSPI builds)
stingad domain-info

# Authenticated assessment from a non-joined box
stingad -d corp.local -c 10.10.10.10 -u alice -p 'P@ssw0rd' enum-users

# Avoid leaking the password to ps/history — read from stdin or env
echo 'P@ssw0rd' | stingad -d corp.local -c 10.10.10.10 -u alice --password-stdin enum-users
STINGAD_PASSWORD='P@ssw0rd' stingad -d corp.local -c 10.10.10.10 -u alice enum-users

# JSON output for piping into other tooling
stingad -d corp.local -c 10.10.10.10 -u alice --password-stdin \
         -o json enum-delegation > delegation.json
```

Global flags (apply to every command):

| Flag | Description |
|------|-------------|
| `-d, --domain`        | Target domain FQDN |
| `-c, --dc-ip`         | Domain controller IP |
| `-u, --user`          | Username |
| `-p, --password`      | Password (leaks to `ps`; prefer the alternatives below) |
| `--password-stdin`    | Read password from stdin (no trailing newline) |
| `$STINGAD_PASSWORD`  | Read password from environment if no flag given |
| `--dns`               | Override DNS resolver (useful from a foreign network) |
| `-o, --output`        | `text` (default), `json`, `csv` |
| `-l, --log`           | Tee output to a log file |
| `-v, --verbose`       | Increase verbosity |

## Command Index

`stingad --help` groups commands by engagement phase. Detailed
walk-throughs live under [`docs/`](docs/).

| Phase | Commands |
|-------|----------|
| **Recon** | `domain-info` `enum-dcs` `enum-users` `enum-computers` `enum-pso` `enum-spns` `enum-service-accounts` `enum-gpo` `enum-sessions` `domain-trusts` `password-policy` `enum-delegation` `enum-cert-templates` `esc6-check` `esc8-check` `find-shares` `find-passwords` `find-empty-passwords` `find-acls` `admin-sdholder` `my-rights` `my-quota` `check-quota` `check-smb-signing` `check-ldap-signing` `laps` `laps-audit` `dump-gmsa` `list-dns-zones` `list-dns-records` `mssql-enum` `mssql-enum-links` `mssql-privs` |
| **Credentials** | `kerberoast` `targeted-kerberoast` `asreproast` `spray` `export-tgt` `export-tgs` `export-all-tgs` `ticket-info` |
| **Privesc** | `rbcd-set` `rbcd-get` `rbcd-clear` `rbcd-s4u` `find-rbcd-targets` `auto-rbcd` `shadow-creds-check` `shadow-creds-add` `shadow-creds-list` `shadow-creds-remove` `shadow-creds-clear` `adcs-esc1` `adcs-esc4` `adcs-auto` `dcsync` `golden` `takeover-computer` |
| **Lateral** | `coerce` `smb-exec` `mssql-exec` `mssql-abuse-link` `mssql-impersonate` `mssql-coerce` |
| **Domain Mod** | `add-user` `delete-user` `add-machine` `add-to-group` `change-password` `set-machine-attr` `disable-machine` `enable-machine` `add-dns` `remove-dns` |
| **Export** | `bloodhound-collect` |
| **Utility** | `version` `completion` `help` |

### BloodHound integration (preview)

`bloodhound-collect` emits a SharpHound v5 ingest zip you can drop
straight into BloodHound CE. The v0.1 stub populates **users,
computers, groups, and the domain envelope** with the right schema
and key properties (SID, enabled, UAC flags, SPNs, LAPS-present,
primary-group SID, etc.). Edges that need second-stage collection —
**Aces, Sessions, LocalAdmins, AllowedToAct, SPNTargets,
SIDHistory** — are emitted as empty arrays with `FailureReason:
not-yet-implemented`. Track [v0.2](CHANGELOG.md) for parity.

## Project Layout

```
cmd/stingad/   CLI entry point and command wiring
pkg/            Public packages, one per capability area
  kerberos/     Kerberos protocol operations
  ldap/         LDAP operations and enumeration
  adcs/         ADCS template inspection
  smb/          SMB and DCERPC helpers
  mssql/        MS-SQL discovery and traversal
  shadow/       Key-credential lifecycle
  models/       Shared data structures
internal/       Private packages (auth, output)
docs/           Long-form documentation
```

## Output Formats

Every command honors `-o {text,json,csv}`. JSON is the recommended
mode when piping into other tooling — schemas are versioned in
[`docs/json-schema.md`](docs/json-schema.md) and stable within a
minor release.

## Development

```bash
make fmt vet test       # local checks
make build              # current platform
make build-all          # linux/darwin/windows amd64
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow.

## Security

Found a vulnerability **in StingAD**? See
[SECURITY.md](SECURITY.md). Do **not** file a public issue.

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

`StingAD` and `Stingrai` are trademarks of Stingrai.io.
