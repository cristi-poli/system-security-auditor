from modules.recommendations import get_recommendations


def test_disabled_firewall():
    firewall = [
        {"profile": "Public", "status": "FAIL"}
    ]

    results = get_recommendations(
        firewall, [], [], {"findings": []}
    )

    assert len(results) == 1
    assert results[0]["severity"] == "High"
    assert results[0]["category"] == "Firewall"


def test_antivirus_warning():
    antivirus = [
        {
            "name": "Signature Updates",
            "status": "WARN",
            "severity": "Medium"
        }
    ]

    results = get_recommendations(
        [], antivirus, [], {"findings": []}
    )

    assert len(results) == 1
    assert results[0]["category"] == "Antivirus"


def test_network_exposure():
    network = [
        {"exposure": "All interfaces"},
        {"exposure": "Localhost only"}
    ]

    results = get_recommendations(
        [], [], network, {"findings": []}
    )

    assert len(results) == 1
    assert results[0]["severity"] == "Unrated"
    assert results[0]["category"] == "Network"


def test_guest_account_enabled():
    users = {
        "findings": [
            {
                "name": "Guest Account",
                "status": "WARN",
                "severity": "Medium"
            }
        ]
    }

    results = get_recommendations([], [], [], users)

    assert len(results) == 1
    assert results[0]["category"] == "User Security"


def test_no_issues():
    results = get_recommendations(
        [], [], [], {"findings": []}
    )

    assert results == []
