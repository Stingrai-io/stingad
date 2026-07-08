# Contributing to StingAD

Thanks for your interest. This document covers what you need to know
before opening an issue or a pull request.

## Code of Conduct

Be technical, be direct, be respectful. Personal attacks, harassment,
and off-topic political flamewars will get you removed from the
project. That's the entire policy.

## Ground Rules

1. **Authorized use only.** Contributions must support legitimate
   security testing. We do not accept code whose only purpose is to
   evade specific commercial defensive products or to harm
   uninvolved third parties.
2. **No production secrets, no client data, no real hashes** in
   issues, PRs, tests, or commits. Sanitize before posting.
3. **One logical change per PR.** Refactors and feature work in
   separate branches.

## Development Setup

```bash
git clone https://github.com/stingrai-io/stingad.git
cd stingad
go mod download
make build
./stingad version
```

Requires **Go 1.25+**. CGO is only needed for the Windows SSPI build
(see `docs/build-windows.md`).

## Before You Submit a PR

```bash
make fmt vet test        # must pass clean
go build ./...           # must build on linux/darwin/windows
```

If you add a new command:

1. Implement the logic in `pkg/<area>/` (LDAP/Kerberos/SMB/ADCS/etc).
2. Register the cobra command in `cmd/stingad/main.go`.
3. Update the command index in `README.md`.
4. Add an entry to `CHANGELOG.md` under `## [Unreleased]`.

If you add a new external dependency, justify it in the PR
description. We aim to keep `go.mod` small.

## Commit Style

- Subject line ≤ 72 chars, imperative mood ("add LAPSv2 reader", not
  "added").
- Reference issues with `#123` in the body.
- Sign-off (`git commit -s`) is encouraged but not required.

## Reporting Bugs

Open an issue using the bug template. Include:

- `stingad version` output
- Target environment (DC OS version, functional level)
- Exact command (with sensitive values redacted)
- Observed vs. expected behavior

For **security** bugs in StingAD itself, see `SECURITY.md` — do not
file a public issue.

## License

By submitting a contribution you agree it is licensed under the
Apache License 2.0 (see `LICENSE`).
