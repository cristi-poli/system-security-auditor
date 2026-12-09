import psutil
import ipaddress


def get_process_name(pid):
    if pid is None:
        return "Unknown"

    try:
        return psutil.Process(pid).name()

    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return "Unknown"


def check_network():
    connections = psutil.net_connections(kind="tcp")
    findings = []

    for connection in connections:
        if connection.status != psutil.CONN_LISTEN:
            continue

        if not connection.laddr:
            continue

        ip = connection.laddr.ip
        port = connection.laddr.port
        pid = connection.pid
        process = get_process_name(pid)

        address = ipaddress.ip_address(ip)

        if address.is_unspecified:
            exposure = "All interfaces"
            status = "REVIEW"
            severity = "Unrated"

        elif address.is_loopback:
            exposure = "Localhost only"
            status = "INFO"
            severity = "None"

        else:
            exposure = "Specific interface"
            status = "INFO"
            severity = "None"

        findings.append({
            "ip": ip,
            "port": port,
            "protocol": "TCP",
            "pid": pid,
            "process": process,
            "exposure": exposure,
            "status": status,
            "severity": severity
        })

    findings.sort(key=lambda finding: finding["port"])

    return findings
