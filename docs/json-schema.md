# JSON Output Schema

Every StingAD command accepts `-o json` and emits a single JSON
object on stdout. Schemas are stable within a minor release; any
breaking change is called out in `CHANGELOG.md`.

## Envelope

```json
{
  "command": "enum-users",
  "version": "0.1.0",
  "timestamp": "2026-05-28T14:00:00Z",
  "target": {
    "domain": "corp.local",
    "dc": "10.10.10.10"
  },
  "result": { ... },
  "errors": []
}
```

| Field | Type | Notes |
|-------|------|-------|
| `command`   | string | Command name, e.g. `enum-users` |
| `version`   | string | `stingad version` of the producing binary |
| `timestamp` | string | ISO-8601 UTC |
| `target`    | object | Connection context |
| `result`    | object \| array | Command-specific payload |
| `errors`    | array of string | Non-fatal warnings emitted during execution |

## Per-command result shapes

> Full per-command schemas will land in a follow-up release. Until
> then, the easiest way to understand a payload is to run the
> command once with `-v -o json` against a lab environment and pipe
> through `jq`.

```bash
stingad -d lab.local -c 10.10.10.10 -u alice -p 'P@ss' \
         -o json domain-info | jq
```

## Stability

- Adding new fields is non-breaking and may happen in any release.
- Removing or renaming fields requires a major-version bump or a
  documented migration window.
- Field types do not change inside a minor release.
