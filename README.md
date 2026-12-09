# System Security Auditor
A Python-based cybersecurity tool for auditing Windows security
configurations, identifying potential security risks, and generating
local security reports.

## Features

- System and hardware information collection
- Windows Firewall configuration auditing
- Microsoft Defender and third-party antivirus detection
- Windows Security Center health assessment
- TCP listening socket and process analysis
- Local user account and administrator group auditing
- Risk classification and security recommendations
- Interactive HTML security dashboard
- JSON report generation
- Automated unit testing with Pytest
- Continuous Integration with GitHub Actions

## Technologies

- Python 3.12
- PowerShell
- Windows Security Center API
- psutil
- Jinja2
- HTML and CSS
- JSON
- Pytest
- GitHub Actions

## Installation

Clone the repository:

```bash
git clone https://github.com/cristi-poli/system-security-auditor.git
cd system-security-auditor
```

Create a virtual environment:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Usage

```bash
python main.py
```

The application performs a local security assessment and generates:

- `reports/security_report.html`
- `reports/security_report.json`

The HTML dashboard opens automatically in the default browser.

## Running Tests

```bash
python -m pytest -v
```

The tests use simulated security findings to validate the
recommendation logic without modifying system settings.

## Privacy and Security

All audit data is processed locally. The application does not
transmit collected system information to external servers.

Generated security reports are excluded from version control.

## Limitations

- Currently supports Windows.
- Some checks may require administrator privileges.
- Listening network sockets do not necessarily represent vulnerabilities.
- Third-party antivirus health is based on Windows Security Center.
- Risk classifications are rule-based and are not official CVSS scores.
- The application does not guarantee complete system security.

This project is intended for educational and defensive
cybersecurity purposes. All security checks are read-only.

## License

MIT License.
