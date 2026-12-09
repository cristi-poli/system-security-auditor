import subprocess
import json


def check_firewall():
    command = (
        "Get-NetFirewallProfile -PolicyStore ActiveStore "
        "-ErrorAction Stop | "
        "Select-Object Name, "
        "@{Name='Enabled';Expression={$_.Enabled.ToString()}} "
        "| ConvertTo-Json"
    )

    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", command],
        capture_output=True,
        text=True,
        check=True,
        timeout=30
    )

    profiles = json.loads(result.stdout)

    if isinstance(profiles, dict):
        profiles = [profiles]

    findings = []

    for profile in profiles:
        enabled = profile["Enabled"]

        if enabled == "True":
            status = "PASS"
            severity = "None"
        elif enabled == "False":
            status = "FAIL"
            severity = "High"
        else:
            status = "UNKNOWN"
            severity = "Unknown"

        findings.append({
            "profile": profile["Name"],
            "enabled": enabled,
            "status": status,
            "severity": severity
        })

    return findings
