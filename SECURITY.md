# Security Policy

## Scope

StingAD is an offensive-security toolkit intended for authorized
penetration testing, red-team engagements, security research, and
educational use only. This policy covers vulnerabilities in StingAD
itself — not in the systems you assess with it.

## Supported Versions

Only the latest minor release on the `main` branch receives security
fixes. Older tagged releases are provided as-is.

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security reports.

- Email: **security@stingrai.io** (PGP key available on request)
- Subject line: `[StingAD] <short summary>`
- Include: affected version (`stingad version`), reproduction steps,
  expected vs. observed behavior, and any patch you have in mind.

We aim to:

- Acknowledge receipt within **2 business days**.
- Provide a triage assessment within **7 business days**.
- Ship a fix or mitigation within **30 days** for high-severity issues.

You will be credited in the release notes unless you request otherwise.

## Out of Scope

The following are not considered vulnerabilities in StingAD:

- The tool successfully performing the documented techniques against
  a target you control or are authorized to assess.
- Detection by EDR/AV products. StingAD does not promise stealth.
- Findings produced by running StingAD against third-party
  infrastructure without authorization — those are your problem,
  not ours.

## Responsible Use

By using StingAD you affirm you have explicit, written authorization
to test the target environment. Stingrai.io accepts no liability for
misuse. See `LICENSE` Section 7-8.
