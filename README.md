# Godspeed

Godspeed is a cross-platform terminal CLI for authorized, passive domain
investigation. It collects public RDAP registration data and common DNS records
and prints the result as JSON.

Godspeed does not scan ports, brute-force directories, enumerate services,
vulnerabilities, or exploit systems. Only use it with targets you own or are
authorized to investigate.

## Features

- Public RDAP domain registration data
- A, AAAA, CNAME, MX, NS, SOA, and TXT DNS records
- JSON output for terminal use and automation
- Domain and authorization validation
- Linux, macOS, and Windows support
- No Python runtime or third-party Node.js dependencies

## Requirements

- Node.js 20 or later
- npm
- Internet access

## Installation

### Linux

Clone the repository and install Godspeed globally:

```bash
git clone https://github.com/Balaji1507/Godspeed-INTELLIGENCE.git
cd Godspeed-INTELLIGENCE
npm install -g .
```

Verify the installation:

```bash
godspeed --help
godspeed --version
```

If global npm permissions are unavailable, use a Node.js version manager or run
Godspeed directly from the repository:

```bash
node bin/godspeed.js --help
```

### macOS

```bash
git clone https://github.com/Balaji1507/Godspeed-INTELLIGENCE.git
cd Godspeed-INTELLIGENCE
npm install -g .
```

### Windows

Run in PowerShell or Command Prompt:

```powershell
git clone https://github.com/Balaji1507/Godspeed-INTELLIGENCE.git
cd Godspeed-INTELLIGENCE
npm install -g .
```

## Usage

### Passive domain lookup

The `--authorized` option confirms that you are permitted to investigate the
target:

```bash
godspeed investigate --target example.com --authorized
```

The command returns JSON containing:

- The normalized target domain
- Collection timestamp
- RDAP registrar, dates, nameservers, and status values
- DNS record type and status
- Source URL for RDAP data

Example output structure:

```json
{
  "tool": "Godspeed",
  "target": "example.com",
  "authorized": true,
  "scope": "passive public RDAP and DNS data",
  "collected_at": "2026-12-10T00:00:00.000Z",
  "rdap": {},
  "dns": {}
}
```

### Save JSON output

```bash
godspeed investigate --target example.com --authorized > example.json
```

### Run without global installation

```bash
node bin/godspeed.js investigate --target example.com --authorized
```

## Command Reference

| Command | Description |
| --- | --- |
| `godspeed --help` | Display command help |
| `godspeed --version` | Display the Godspeed version |
| `godspeed investigate --target <domain> --authorized` | Collect passive RDAP and DNS data |

## Scope and Limitations

Godspeed only supports fully qualified domain names. It does not accept IP
addresses, localhost names, or usernames. The RDAP and DNS services used by
the tool are public third-party services, so availability and response fields
can vary.

Collected DNS and registration data should be treated as unverified until
confirmed through an independent source.

## Development

Run the test suite from the repository root:

```bash
npm test
```

The CLI implementation is in [`bin/godspeed.js`](bin/godspeed.js). Package
metadata is in [`package.json`](package.json).

## Uninstall

```bash
npm uninstall -g godspeed-cli
```
