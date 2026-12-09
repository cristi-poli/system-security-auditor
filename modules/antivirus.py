import subprocess
import json
import ctypes


def get_registered_antivirus():
    command = (
        "Get-CimInstance -Namespace root/SecurityCenter2 "
        "-ClassName AntiVirusProduct -ErrorAction Stop | "
        "Select-Object displayName, productState | ConvertTo-Json"
    )

    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", command],
        capture_output=True,
        text=True,
        check=True,
        timeout=30
    )

    if not result.stdout.strip():
        return []

    products = json.loads(result.stdout)

    if isinstance(products, dict):
        products = [products]

    return products


def get_antivirus_health():
    try:
        health = ctypes.c_int()
        antivirus_provider = 4

        result = ctypes.windll.wscapi.WscGetSecurityProviderHealth(
            antivirus_provider,
            ctypes.byref(health)
        )

        if result != 0:
            return "UNKNOWN", "Unknown"

        if health.value == 0:
            return "PASS", "None"
        elif health.value == 1:
            return "UNKNOWN", "Unknown"
        elif health.value == 2:
            return "FAIL", "High"
        elif health.value == 3:
            return "WARN", "Medium"

        return "UNKNOWN", "Unknown"

    except (OSError, AttributeError):
        return "UNKNOWN", "Unknown"


def check_antivirus():
    findings = []
    products = get_registered_antivirus()

    for product in products:
        findings.append({
            "name": f"{product['displayName']} - Registered",
            "enabled": None,
            "status": "INFO",
            "severity": "None"
        })

    status, severity = get_antivirus_health()

    findings.append({
        "name": "Overall Antivirus Health",
        "enabled": True if status == "PASS" else None,
        "status": status,
        "severity": severity
    })

    third_party = [
        product for product in products
        if product["displayName"].lower()
        not in ("windows defender", "microsoft defender antivirus")
    ]

    if third_party:
        findings.append({
            "name": "Third-party antivirus detected",
            "enabled": None,
            "status": "INFO",
            "severity": "None"
        })

        findings.append({
            "name": "Defender-specific checks skipped",
            "enabled": None,
            "status": "SKIP",
            "severity": "None"
        })

        return findings

    command = (
        "Get-MpComputerStatus -ErrorAction Stop | "
        "Select-Object AntivirusEnabled, "
        "RealTimeProtectionEnabled, "
        "BehaviorMonitorEnabled, "
        "NISEnabled, "
        "DefenderSignaturesOutOfDate | ConvertTo-Json"
    )

    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", command],
        capture_output=True,
        text=True,
        check=True,
        timeout=30
    )

    antivirus = json.loads(result.stdout)

    checks = {
        "Antivirus": "AntivirusEnabled",
        "Real-Time Protection": "RealTimeProtectionEnabled",
        "Behavior Monitoring": "BehaviorMonitorEnabled",
        "Network Inspection": "NISEnabled"
    }

    for name, property_name in checks.items():
        enabled = antivirus.get(property_name)

        if enabled is True:
            status = "PASS"
            severity = "None"
        elif enabled is False:
            status = "WARN"
            severity = "Medium"
        else:
            status = "UNKNOWN"
            severity = "Unknown"

        findings.append({
            "name": name,
            "enabled": enabled,
            "status": status,
            "severity": severity
        })

    outdated = antivirus.get("DefenderSignaturesOutOfDate")

    if outdated is False:
        status = "PASS"
        severity = "None"
    elif outdated is True:
        status = "WARN"
        severity = "Medium"
    else:
        status = "UNKNOWN"
        severity = "Unknown"

    findings.append({
        "name": "Signature Updates",
        "enabled": not outdated if outdated is not None else None,
        "status": status,
        "severity": severity
    })

    return findings
