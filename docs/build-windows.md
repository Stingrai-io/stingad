# Building StingAD for Windows

Two build modes are supported on Windows:

| Mode | CGO | Authentication | Build environment |
|------|-----|----------------|-------------------|
| **Static (default)** | off | Requires `-u/-p` | Any platform with the Go toolchain |
| **SSPI**             | on  | Uses current user's Kerberos ticket | Windows with MinGW-w64 |

The static build is what GoReleaser ships and what we recommend for
99% of use cases. The SSPI build is convenient when running from a
domain-joined operator workstation.

## Static build (any host)

```bash
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -o stingad.exe ./cmd/stingad
```

Use:

```powershell
.\stingad.exe -d corp.local -c 10.10.10.10 -u alice -p 'P@ssw0rd' domain-info
```

## SSPI build (on Windows)

Prerequisites:

- Go 1.26+
- MinGW-w64 (`choco install mingw`) on `%PATH%`

```powershell
$env:CGO_ENABLED = '1'
go build -o stingad.exe .\cmd\stingad
```

On a domain-joined machine this build will bind to the DC using the
current user's Kerberos session — no credentials needed on the
command line:

```powershell
.\stingad.exe domain-info
```

## Troubleshooting

**`gcc: command not found`** — install MinGW-w64 and re-open the
shell so `%PATH%` picks it up.

**`undefined reference to ldap_init`** — `wldap32.lib` lives in the
Windows SDK. Either install the SDK or fall back to the static build.

**`go env CGO_ENABLED` prints 0** — `$env:CGO_ENABLED = '1'` only
affects the current PowerShell session; set it again in new shells
or use `go env -w CGO_ENABLED=1`.

## Build dimensions

| | Static | SSPI |
|--|--------|------|
| Binary size | ~10 MB | ~11 MB |
| Build time  | ~30 s  | ~2 min |
| Cross-compile | yes | no |
| Auto-auth on domain-joined hosts | no | yes |
