
<p align="center">
  <img src="docs/assets/reconx-banner.png"
       alt="ReconX Security Assessment Framework"
       width="850">
</p>

# ReconX

### Evidence-Based Cybersecurity Assessment Framework
![Tests](https://github.com/hafeeznedge/ReconX/actions/workflows/tests.yml/badge.svg)
![Version](https://img.shields.io/badge/version-0.1.0-blue)
![Python](https://img.shields.io/badge/Python-3.10+-yellow)
![Platform](https://img.shields.io/badge/Platform-Linux-green)

ReconX is a modular Python command-line security
assessment framework designed for vulnerability
assessment, security configuration auditing,
risk prioritization and remediation retesting.

Developed by Mohammed Hafeez.

## Features

- Network inventory and Nmap XML analysis
- NIST NVD vulnerability intelligence integration
- CVE and CVSS 3.1/4.0 processing
- HTTP security header auditing
- SSL/TLS certificate verification
- Linux security configuration auditing
- Centralized remediation prioritization
- Automated PDF security reporting
- SQLite assessment history
- Before-and-after remediation comparison
- Hardened XML parsing
- Automated regression testing
- Color-coded interactive terminal menu

## Technology Stack

Python, Kali Linux, Nmap, OpenSSL, SQLite,
Rich, ReportLab, DefusedXML, Git and GitHub Actions.

## Architecture

```mermaid
flowchart TD
    A[Network Evidence] --> E[ReconX Risk Engine]
    B[CVE Intelligence] --> E
    C[HTTP and TLS Audit] --> E
    D[Linux Security Audit] --> E
    E --> F[Unified Assessment]
    F --> G[PDF Report]
    C --> H[SQLite History]
    D --> H
    H --> I[Remediation Comparison]
```

## Installation

Requires Linux and Python 3.10 or newer.
Nmap and OpenSSL are used for the local lab.

```bash
git clone https://github.com/hafeeznedge/ReconX.git
cd ReconX
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
```

### Verify Installation

```bash
reconx doctor
```

### Launch ReconX

```bash
reconx
```

## Available Commands

| Command | Purpose |
|---|---|
| doctor | Check system environment |
| banner | Display ReconX banner |
| inventory | Analyze Nmap XML evidence |
| cve | Retrieve vulnerability intelligence |
| audit | Audit local HTTP and TLS services |
| linux | Audit Linux security configuration |
| risk | Consolidate security assessments |
| report | Generate PDF security reports |
| history | Manage assessment history |
| compare | Compare remediation results |
| menu | Open interactive terminal menu |

## Usage

```bash
mkdir -p reports evidence

reconx menu
reconx --help
reconx doctor
reconx linux --json reports/linux-audit.json

reconx risk reports/linux-audit.json \
  --json reports/assessment.json

reconx report reports/assessment.json \
  --output reports/security-report.pdf
```

For the complete HTTPS assessment and remediation
demonstration, see [Lab Guide](docs/LAB.md).

## Verified Lab Results

During local HTTPS testing:

- Two security controls improved from REVIEW to PASS.
- Two additional controls improved to PRESENT.
- Two TLS controls remained unchanged and passed.
- An 11-page security assessment PDF was generated.

Controls marked PRESENT require further validation.


## Project Demonstration

### Interactive Terminal Menu

![ReconX Interactive Menu](docs/screenshots/menu.png)

### Environment Verification

![ReconX Environment](docs/screenshots/doctor.png)

### Security Assessment

![Risk Analysis](docs/screenshots/assessment.png)

### Remediation Retesting

![Remediation Results](docs/screenshots/retest.png)

### Automated Testing (Earlier Milestone)

![Automated Tests](docs/screenshots/tests.png)

## Technical Achievements

| Metric | Result |
|---|---|
| CLI commands | 11 |
| Locally passing automated tests | 24 |
| CI Python versions | 3.10, 3.12, 3.14 |
| Initial security report | 11 pages |
| Controls improved to PASS | 2 |
| Controls improved pending validation | 2 |

## Automated Testing

```bash
python -m unittest discover -s tests -v
```

Tests cover XML parsing, vulnerability intelligence,
HTTP auditing, permission analysis, deduplication,
assessment history, report generation and CLI behavior.

## Security Design

- Loopback-only HTTP/TLS assessment
- Read-only Linux auditing
- Certificate verification enabled
- Parameterized SQLite queries
- XML entity and external reference protection
- Private keys and assessment evidence excluded from Git
- Potential CVE matches distinguished from verified findings

## Limitations

ReconX is a portfolio security assessment framework,
not a replacement for a complete enterprise scanner.

CVE candidates require manual applicability verification.
The HTTP auditor checks a single response.
The Linux auditor does not perform complete compliance audits.
No exploitation is performed.

## Responsible Use

Use this software only on systems you own or have
explicit authorization to assess.

## Development

Developed with AI-assisted programming and
hands-on validation in an isolated Kali Linux lab.

## Sample Security Deliverables

ReconX produces structured security assessment reports
and evidence-based remediation comparisons.

- [Sample Security Assessment PDF](docs/samples/ReconX-Sample-Assessment.pdf)
- [Remediation Retest Evidence](docs/samples/remediation-retest.json)

### Verified Remediation Results

| Security Control | Before | After |
|---|---|---|
| MIME-sniffing protection | REVIEW | PASS |
| Content Security Policy | REVIEW | PRESENT |
| Clickjacking protection | REVIEW | PRESENT |
| Referrer Policy | REVIEW | PASS |

All demonstration results were obtained from an
authorized local HTTPS testing environment.

Controls marked PRESENT require additional validation.
