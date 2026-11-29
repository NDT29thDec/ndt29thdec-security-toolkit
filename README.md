# NDT29thDec Security Toolkit

Lightweight, cross-platform static security scanner for source code and configuration.

- Python 3.10+
- Windows, Linux, macOS
- Python standard library only at runtime
- Text, JSON, and SARIF 2.1.0 reports
- Local-only scanning; no source upload or network calls

> **Alpha software.** This is a heuristic first-pass scanner, not a complete SAST platform,
> malware detector, penetration-testing tool, or proof of security. Findings require review.
> A clean scan does not prove that software is secure.

## Install

Install the package before using the `ndt29thdec-scan` command. On Windows, run these
commands in PowerShell from the project directory:

```powershell
py -3 -m pip install .
py -3 -m ndt29thdec_security scan .
```

The `python -m ndt29thdec_security` form does not depend on the Python Scripts directory
being present in `PATH`. After installation, the console command is also available:

```powershell
ndt29thdec-scan scan .
```

If PowerShell says that `ndt29thdec-scan` is not recognized, close and reopen the terminal
after installation, or continue using `py -3 -m ndt29thdec_security`. If `py` is unavailable,
replace it with `python`.

For development:

```powershell
py -3 -m pip install -e .
py -3 -m unittest discover -s tests -v
```

## Usage

```bash
ndt29thdec-scan scan ./project
ndt29thdec-scan scan . --format json --output report.json
ndt29thdec-scan scan . --format sarif --output results.sarif
ndt29thdec-scan scan . --fail-on high
ndt29thdec-scan scan . --exclude "*.generated.*" --max-file-size 2000000
```

Exit codes: `0` no findings at/above threshold; `1` threshold met; `2` invalid input or runtime error.
Threshold choices: `none`, `low`, `medium`, `high`, `critical`.

## Included checks (v0.1.0)

| Rule | Severity | Indicator |
|---|---|---|
| `NDT29THDEC.SECRET.PRIVATE_KEY` | Critical | PEM private-key marker |
| `NDT29THDEC.SECRET.GENERIC` | High | Secret-like assignment with non-placeholder value |
| `NDT29THDEC.PY.EVAL` / `NDT29THDEC.PY.EXEC` | High | Python dynamic code execution |
| `NDT29THDEC.PY.PICKLE` | High | Python pickle deserialization |
| `NDT29THDEC.PY.SUBPROCESS_SHELL` | High | Python subprocess with `shell=True` |
| `NDT29THDEC.JS.EVAL` | High | JavaScript dynamic code execution |
| `NDT29THDEC.JS.INNERHTML` | Medium | `innerHTML` assignment |
| `NDT29THDEC.SQL.STRING_BUILD` | Medium | SQL-like text with concatenation/interpolation |
| `NDT29THDEC.TLS.VERIFY_DISABLED` | High | Common TLS verification disabling patterns |
| `NDT29THDEC.CORS.PERMISSIVE` | Medium | Wildcard CORS origin |
| `NDT29THDEC.CONFIG.DEBUG_ENABLED` | Low | Debug mode explicitly enabled |

The first release recognizes common file extensions for Python, JS/TS, Java, C#, PHP, Go,
Ruby, Rust, C/C++, shell, and common configuration formats. Rules use lexical heuristics,
not full language parsers; false positives and false negatives are expected.

## GitHub Actions / SARIF

The included `.github/workflows/security-scan.yml` installs the package and invokes it with
`python -m ndt29thdec_security`, avoiding reliance on the runner's console-script `PATH`.
It excludes the rule-definition source and intentional vulnerable test fixtures from the
repository's own scan, because those files contain examples such as `eval()` and fake secrets
that would otherwise trigger the heuristic rules. These exclusions apply only to this project's
self-scan workflow; they are not default exclusions when scanning another target.

The workflow creates a SARIF 2.1.0 report and uploads it as a downloadable GitHub Actions
artifact. This does not require GitHub Code Scanning to be enabled. To publish findings into
the repository's Security / Code scanning tab instead, configure GitHub Code Security for the
repository and add a SARIF upload step with the required `security-events: write` permission.
Availability depends on the repository visibility and account plan.

For production, pin GitHub Actions to immutable commit SHAs according to your supply-chain policy.

## Privacy and limitations

The scanner reads files locally and does not transmit them. Finding reports omit matched source
lines and secret values. Review reports before publishing because file paths and metadata can
still be sensitive. It does not query CVE databases, validate live credentials, perform dynamic
tests, inspect control/data flow, or execute payloads. Scan only repositories you own or are
authorized to assess.

## License

MIT. See [LICENSE](LICENSE).
