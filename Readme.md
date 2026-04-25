# Web Audit

Web Audit is a command-line web security auditing tool written in Python.
It runs a parallel pipeline of security plugins (DNS, TLS, HTTP security
headers, redirects, open ports, cookies, email posture, WAF detection,
technology fingerprinting, subdomain discovery, rate-limit probing, and
more) and exports a structured report as plain text and/or JSON.

The tool is self-contained: it does not depend on `requests`, `httpx` or
any heavy HTTP framework, which keeps the binary small and the Nuitka
build predictable.

## Highlights

- CLI-only workflow with a rich terminal progress bar.
- Parallel plugin architecture with DNS-aware scheduling.
- Domain normalisation: accepts URLs, IDN names, ports and trailing slashes.
- Plugin selection through `--only` and `--skip`.
- Text **and/or** JSON output, soft-404 aware probing, Ctrl+C safe.
- Centralised project metadata in `config.py`.
- Windows onefile build support via Nuitka.

## Project Structure

```text
web-audit/
  build.ps1                   # Nuitka onefile build script
  config.py                   # Central application metadata
  requirements.txt            # Runtime and build dependencies
  web_audit_app.py            # CLI entry point
  core/
    audit_service.py          # Orchestration, parallel execution, progress bar
    dns_utils.py              # DNS query helpers with caching
    domain_utils.py           # Domain / hostname normalisation helpers
    http_client.py            # Low-level HTTP / TCP helpers + soft-404 detection
    models.py                 # Audit data models, scoring, grading
    reporting.py              # Text and JSON report generation
    plugins/
      base.py, registry.py    # Plugin interface and registry
      admin.py, cookies.py, dns_inventory.py, domain.py, email.py,
      fingerprint.py, headers.py, ports.py, rate_limit.py, redirects.py,
      resolution.py, subdomains.py, tls.py, waf.py, wordlists.py
```

## Requirements

- Python 3.11+
- Windows is recommended for the Nuitka build script, but the tool runs on
  any platform where the dependencies install cleanly.

## Installation

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Usage

Show the CLI help:

```powershell
python web_audit_app.py --help
```

Run a full audit with every default:

```powershell
python web_audit_app.py example.com
```

Choose the output folder, enable verbose per-plugin output and generate
both text and JSON:

```powershell
python web_audit_app.py example.com --output-dir .\reports --verbose --format both
```

Tune parallelism and opt-in to active rate-limit probing:

```powershell
python web_audit_app.py example.com -w 10 --detect-rate-limit
```

Run a subset of plugins only:

```powershell
python web_audit_app.py example.com --only tls,headers,email
```

Run everything except one plugin:

```powershell
python web_audit_app.py example.com --skip subdomains
```

List every plugin known to the engine:

```powershell
python web_audit_app.py --list-plugins
```

### CLI options

| Option | Description |
| --- | --- |
| `domain` | Target hostname (URLs, IDN names and ports are normalised). |
| `-o`, `--output-dir` | Folder for the generated report(s) (default: next to the binary). |
| `-v`, `--verbose` | Print each plugin's output as soon as it finishes. |
| `-q`, `--quiet` | Hide banners and the progress bar (print only report paths). |
| `-w`, `--workers` | Parallel workers (default: 5). |
| `--detect-rate-limit` | Actively probe rate-limit behaviour (authorised targets only). |
| `--only NAMES` | Comma-separated list of plugin names to run exclusively. |
| `--skip NAMES` | Comma-separated list of plugin names to skip. |
| `--format FORMAT` | Report format: `text`, `json`, or `both` (default: `text`). |
| `--no-color` | Disable ANSI colour output. |
| `--timeout SECONDS` | Soft upper bound for the full audit run. |
| `--list-plugins` | List every available plugin and exit. |
| `--version` | Print the application version and exit. |

Generated reports follow the pattern:

```text
audit_example_com.txt
audit_example_com.json   (when --format json or --format both is used)
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Audit completed successfully and report(s) written. |
| `1` | Audit finished but report generation failed. |
| `2` | Invalid CLI arguments (handled by `argparse`). |
| `130` | Audit aborted by the user (Ctrl+C). |

## Domain plugin checks

The *Domain* plugin combines four complementary checks:

1. WHOIS lookup (registrar and lifecycle dates).
2. Basic DNS resolution (A + NS records).
3. Wayback historical visibility (lightweight OSINT signal).
4. Local TLS certificate inspection via a direct handshake on port 443.

Certificate scoring rules:

- `ok` when expiration is more than 30 days away.
- `warn` when expiration is less than 30 days away or unavailable.
- `fail` when the certificate has already expired.
- `info` when no certificate can be retrieved.

The report includes a short certificate context (CN / SAN preview) to
help with quick triage.

## Email plugin checks

The *Email* plugin automatically re-scopes itself to the registrable
domain (eTLD+1) so that `api.shop.example.com` audits the correct SPF /
DMARC / MTA-STS records on `example.com`.

## Build a Windows executable (Nuitka)

Standard build (onefile, compressed):

```powershell
.\build.ps1
```

Build without onefile compression (faster build time, larger executable):

```powershell
.\build.ps1 -NoCompression
```

Expected artifact:

```text
dist/web-audit.exe
```

Run the compiled executable:

```powershell
.\dist\web-audit.exe example.com
```

## Notes

- `dnspython` is a required runtime dependency.
- `cryptography` is used to parse X.509 certificates retrieved locally
  from the target endpoint.
- `tldextract` is used for robust public-suffix parsing.
- `python-whois` is used for the WHOIS check.
- `build/`, `dist/`, `reports/` and `*.spec` files are generated artefacts.

## License

This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
© 2026 Thomas Bouret (alias Satt105)
