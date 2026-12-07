# MASTER OSINT

MASTER OSINT is a Python CLI project for collecting publicly available
information using passive OSINT sources. It does not perform active scanning,
vulnerability assessment, exploitation, or AI-based analysis.

## Phase 1: Python Foundation

Create and activate the virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Check the CLI:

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

Collect public username profiles with Sherlock:

```powershell
python main.py collect-username --target analyst_123 --authorized
```

Collect public username profiles with WhatsMyName:

```powershell
python main.py collect-whatsmyname --target analyst_123 --authorized
```

Run tests:

```powershell
python -m pytest
```
