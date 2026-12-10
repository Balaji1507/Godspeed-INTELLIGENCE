# Godspeed

Godspeed is a cross-platform terminal CLI for authorized passive domain
lookups. It uses Node.js, requires no Python or third-party packages, and
collects public RDAP registration data and standard DNS records. It does not
perform port scans, active service enumeration, or exploitation.

## Install on Linux

Install Node.js 20 or later, then clone the GitHub repository and install the
CLI:

```sh
git clone https://github.com/<your-username>/<your-repository>.git
cd <your-repository>
npm install -g .
godspeed --help
```

If you prefer not to install globally, run it directly:

```sh
node bin/godspeed.js investigate --target example.com --authorized
```

## Usage

Run a passive domain lookup for a domain you are authorized to investigate:

```sh
godspeed investigate --target example.com --authorized
```

The CLI prints a JSON report to the terminal. It checks RDAP and A, AAAA, CNAME,
MX, NS, SOA, and TXT DNS records. It does not scan or probe services.

Run the test suite with `npm test`.

## Legacy Python application

The original MASTER OSINT collection and reporting application remains
available in Python and has its own installation steps below. The Godspeed
Node.js CLI above is a focused, Python-free passive domain lookup tool.

MASTER OSINT is a Python CLI for collecting and organizing public passive OSINT
information. It produces JSON and HTML reports, preserves raw evidence with
SHA256 hashes, and stores investigations in SQLite.

## Scope

Permitted:

- RDAP and public DNS records
- Certificate Transparency subdomains
- Public website headers and technology indicators
- Public GitHub and organization dataw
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
python -m pip install -e .
```

## CLI

After installation, run the CLI directly in your terminal:

```powershell
master-osinter --help
master-osinter --version
```

The existing `master-osint` command and `python main.py` invocation are also
supported. If PowerShell says the command is not recognized, add Python's
Scripts directory to your `PATH` and reopen the terminal. Check commands:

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
