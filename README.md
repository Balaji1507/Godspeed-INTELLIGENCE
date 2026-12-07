# MASTER OSINT

MASTER OSINT is a Python CLI for collecting and organizing public passive OSINT
information. It produces JSON and HTML reports, preserves raw evidence with
SHA256 hashes, and stores investigations in SQLite.

## Scope

Permitted:

- RDAP and public DNS records
- Certificate Transparency subdomains
- Public website headers and technology indicators
- Public GitHub and organization data
- Public username profiles
- Authorized document and image metadata
- Wayback Machine archive records
- Public IP/RDAP ownership data

Excluded:

- Port scanning or active service enumeration
- Directory brute-forcing
- Vulnerability scanning or exploitation
- Private repository access or credential harvesting
- AI/LLM interpretation or recommendations

## Installation

Create and activate the virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## CLI

Check commands:

```powershell
python main.py --help
python main.py --version
```

Create an authorized target record:

```powershell
python main.py investigate --target example.com --authorized
python main.py investigate --target alice@example.com --authorized
python main.py investigate --target analyst_123 --authorized
```

Run a passive domain investigation:

```powershell
python main.py investigate --target example.com --authorized --modules rdap,dns,crtsh,website
```

Run selected username sources:

```powershell
python main.py collect-username --target analyst_123 --authorized
python main.py collect-whatsmyname --target analyst_123 --authorized
```

Inspect and retrieve saved investigations:

```powershell
python main.py list-investigations --database output\master_osint.db
python main.py show-investigation --id INV-0001 --database output\master_osint.db
```

## Report Outputs

Each investigation can generate:

- JSON findings and evidence
- HTML collection report
- Optional PDF report through WeasyPrint
- SQLite investigation, findings, and evidence records
- Raw evidence files and SHA256 manifest

Findings remain `unverified` unless independently confirmed. Evidence hashes
verify file integrity only; they do not verify the truth of a finding.

## Testing

```powershell
python -m pytest -q
python -m compileall -q main.py core database modules reports
```

Run tests:

```powershell
python -m pytest
```
