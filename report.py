import json
from pathlib import Path
from datetime import datetime
from jinja2 import Environment, FileSystemLoader, select_autoescape
from modules.recommendations import get_recommendations



def generate_report(system_info, firewall, antivirus, network, users):
    base_dir = Path(__file__).resolve().parent
    reports_dir = base_dir / "reports"
    templates_dir = base_dir / "templates"

    reports_dir.mkdir(exist_ok=True)

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    firewall_passed = 0

    for finding in firewall:
        if finding["status"] == "PASS":
            firewall_passed += 1

    antivirus_status = "UNKNOWN"

    for finding in antivirus:
        if finding["name"] == "Overall Antivirus Health":
            antivirus_status = finding["status"]
            break

    report_data = {
        "generated_at": generated_at,
        "system_info": system_info,
        "firewall": firewall,
        "firewall_passed": firewall_passed,
        "antivirus": antivirus,
        "antivirus_status": antivirus_status,
        "network": network,
        "users": users,
        "recommendations": get_recommendations(
            firewall, antivirus, network, users
        )
    }

    # Generate JSON report
    json_path = reports_dir / "security_report.json"

    with open(json_path, "w", encoding="utf-8") as file:
        json.dump(report_data, file, indent=4, ensure_ascii=False)

    # Generate HTML report
    environment = Environment(
        loader=FileSystemLoader(str(templates_dir)),
        autoescape=select_autoescape(["html"])
    )

    template = environment.get_template("report.html")
    html_content = template.render(**report_data)

    html_path = reports_dir / "security_report.html"

    with open(html_path, "w", encoding="utf-8") as file:
        file.write(html_content)

    return html_path, json_path
