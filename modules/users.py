import subprocess
import json


def check_users():
    command = (
        "$ErrorActionPreference = 'Stop'; "
        "$users = @(Get-LocalUser | "
        "Select-Object Name, Enabled, PasswordRequired, "
        "@{Name='SID';Expression={$_.SID.Value}}); "
        "$admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | "
        "Select-Object Name, ObjectClass); "
        "@{Users=$users; Administrators=$admins} | "
        "ConvertTo-Json -Depth 4"
    )

    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", command],
        capture_output=True,
        text=True,
        check=True,
        timeout=30
    )

    data = json.loads(result.stdout)

    users = data["Users"]
    administrators = data["Administrators"]

    active_users = 0
    disabled_users = 0
    findings = []

    for user in users:
        if user["Enabled"]:
            active_users += 1
        else:
            disabled_users += 1

        if user["SID"].endswith("-501"):
            if user["Enabled"]:
                status = "WARN"
                severity = "Medium"
            else:
                status = "PASS"
                severity = "None"

            findings.append({
                "name": "Guest Account",
                "status": status,
                "severity": severity
            })

        if user["Enabled"] and user["PasswordRequired"] is False:
            findings.append({
                "name": f"Password not required: {user['Name']}",
                "status": "WARN",
                "severity": "Medium"
            })

    return {
        "total_users": len(users),
        "active_users": active_users,
        "disabled_users": disabled_users,
        "administrator_count": len(administrators),
        "administrators": administrators,
        "findings": findings
    }
