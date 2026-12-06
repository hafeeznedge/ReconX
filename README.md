![Tests](https://github.com/hafeeznedge/ReconX/actions/workflows/tests.yml/badge.svg)
![Version](https://img.shields.io/badge/version-0.1.0-blue)
![Python](https://img.shields.io/badge/Python-3.10+-yellow)
![Platform](https://img.shields.io/badge/Platform-Linux-green)
![License](https://img.shields.io/badge/License-MIT-green)
![Tests](https://img.shields.io/badge/Local_Tests-24_Passed-brightgreen)

# ReconX

### Modular Security Assessment Framework

ReconX is a Python-based command-line cybersecurity
framework for authorized security assessments,
configuration auditing and remediation validation.


## Interactive Terminal Interface

![ReconX Interactive Menu](docs/screenshots/menu.png)

## Sample Security Assessment

[Download Sample PDF Report](docs/samples/ReconX-Sample-Assessment.pdf)


## Features

- Network inventory and Nmap XML analysis
- CVE intelligence using the NIST NVD API
- Published CVSS severity analysis
- HTTP security header auditing
- SSL/TLS certificate verification
- Linux system security auditing
- Centralized remediation prioritization
- Professional PDF report generation
- SQLite assessment history
- Before-and-after remediation comparison
Add Color-coded interactive terminal interface under Features
- Color-coded interactive terminal interface

## Technologies

Python, Kali Linux, Nmap, OpenSSL, SQLite,
Rich, ReportLab and NIST NVD API RICH.

## Architecture

Security Evidence
    |
Analysis Modules
    |
Centralized Risk Engine
    |
Assessment History and Remediation Retesting
    |
PDF and JSON Reports

## Installation

```bash
git clone YOUR_REPOSITORY_URL
cd ReconX
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

## Usage

Launch the interactive interface:

```bash
reconx
```

Display available commands:

```bash
reconx --help
```

Check system requirements:

```bash
reconx doctor
```

Perform a local Linux security audit:

```bash
reconx linux
```

## Testing

```bash
python -m unittest discover -s tests -v
```

Development milestone: 24 automated tests passed.

...

## Security and Limitations

ReconX is designed for authorized assessments and
controlled security laboratories.

Active HTTP/TLS auditing is restricted to local
loopback services. CVE matches require manual
validation and do not establish exploitability.

ReconX is not a replacement for comprehensive
professional penetration testing.

Private assessment evidence is excluded from
the public repository.

## Development

Built as an independent cybersecurity portfolio
project using AI-assisted development and
hands-on security lab testing.

## Author

Mohammed Hafeez

Cybersecurity | Ethical Hacking | VAPT
