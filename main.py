import subprocess
import webbrowser
import psutil

from jinja2 import TemplateError
from modules.system_info import get_system_info
from modules.firewall import check_firewall
from modules.antivirus import check_antivirus
from modules.network import check_network
from modules.users import check_users
from report import generate_report


def run_check(name, function):
    print(f"[+] Checking {name}...", end=" ", flush=True)

    try:
        result = function()
        print("OK")
        return result

    except (subprocess.SubprocessError, OSError,
            ValueError, psutil.Error, KeyError) as error:
        print("ERROR")
        print(f"    {error}")
        return None


def main():
    print("=" * 50)
    print("SYSTEM SECURITY AUDITOR")
    print("Version 0.7")
    print("=" * 50)
    print()

    system_info = run_check("System Information", get_system_info)
    firewall = run_check("Windows Firewall", check_firewall)
    antivirus = run_check("Antivirus Protection", check_antivirus)
    network = run_check("Network Security", check_network)
    users = run_check("User Security", check_users)

    results = [system_info, firewall, antivirus, network, users]

    if any(result is None for result in results):
        print("\nAudit incomplete. Report not generated.")
        return

    print("\n" + "=" * 50)
    print("AUDIT SUMMARY")
    print("=" * 50)

    firewall_passed = sum(
        1 for item in firewall if item["status"] == "PASS"
    )

    antivirus_status = "UNKNOWN"

    for item in antivirus:
        if item["name"] == "Overall Antivirus Health":
            antivirus_status = item["status"]
            break

    network_review = sum(
        1 for item in network if item["status"] == "REVIEW"
    )

    print(f"Firewall profiles enabled: {firewall_passed}/{len(firewall)}")
    print(f"Antivirus health: {antivirus_status}")
    print(f"TCP listening sockets: {len(network)}")
    print(f"Network findings to review: {network_review}")
    print(f"Local users: {users['total_users']}")
    print(f"Administrator members: {users['administrator_count']}")

    print("\n[+] Generating security reports...")

    try:
        html_path, json_path = generate_report(
            system_info, firewall, antivirus, network, users
        )

    except (OSError, TemplateError, ValueError, TypeError) as error:
        print(f"[ERROR] Report generation failed: {error}")
        return

    print("[OK] HTML report generated")
    print("[OK] JSON report generated")

    print(f"\nHTML: {html_path}")
    print(f"JSON: {json_path}")

    print("\n[+] Opening security dashboard...")

    if not webbrowser.open(html_path.as_uri()):
        print("Open the HTML report manually.")

    print("\nAudit completed successfully.")


if __name__ == "__main__":
    main()
