def get_recommendations(firewall, antivirus, network, users):
    recommendations = []

    for item in firewall:
        if item["status"] == "FAIL":
            recommendations.append({
                "category": "Firewall",
                "severity": "High",
                "finding": f"{item['profile']} firewall is disabled",
                "recommendation": "Review and enable firewall protection."
            })

    for item in antivirus:
        if item["status"] in ("WARN", "FAIL", "UNKNOWN"):
            recommendations.append({
                "category": "Antivirus",
                "severity": item["severity"],
                "finding": item["name"] + " requires attention",
                "recommendation": "Verify antivirus protection and updates."
            })

    exposed_sockets = [
        item for item in network
        if item["exposure"] != "Localhost only"
    ]

    if exposed_sockets:
        recommendations.append({
            "category": "Network",
            "severity": "Unrated",
            "finding": f"{len(exposed_sockets)} non-loopback TCP listening sockets",
            "recommendation": (
                "Review listening services and firewall rules. "
                "Disable unnecessary services where appropriate."
            )
        })

    for item in users["findings"]:
        if item["status"] in ("WARN", "FAIL"):
            recommendations.append({
                "category": "User Security",
                "severity": item["severity"],
                "finding": item["name"],
                "recommendation": "Review account settings and access policies."
            })

    return recommendations
