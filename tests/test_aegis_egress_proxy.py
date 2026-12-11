"""Static egress proxy and capture sandbox deployment tests."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SQUID_CONF = (REPO_ROOT / "deploy" / "egress-proxy" / "squid.conf").read_text()
SECCOMP = REPO_ROOT / "deploy" / "capture" / "seccomp.json"

EXPECTED_BLOCKED = {
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
}


def _acl_values(name: str) -> list[str]:
    values: list[str] = []
    for line in SQUID_CONF.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "acl" and parts[1] == name:
            values.extend(parts[3:])
    return values


def test_squid_blocked_destinations_equal_d08_exactly() -> None:
    blocked = {str(ipaddress.ip_network(value, strict=False)) for value in _acl_values("blocked_dst")}
    assert blocked == EXPECTED_BLOCKED

    metadata_v4 = ipaddress.ip_address("169.254.169.254")
    metadata_v6 = ipaddress.ip_address("fd00:ec2::254")
    assert any(metadata_v4 in ipaddress.ip_network(cidr) for cidr in blocked)
    assert any(metadata_v6 in ipaddress.ip_network(cidr) for cidr in blocked)


def test_squid_allows_only_ports_80_and_443_and_connect_to_443() -> None:
    assert set(_acl_values("safe_ports")) == {"80", "443"}
    assert _acl_values("ssl_port") == ["443"]
    assert _acl_values("connect_method") == ["CONNECT"]
    assert "http_port 3128" in SQUID_CONF
    assert "http_access deny blocked_dst" in SQUID_CONF
    assert "http_access deny !safe_ports" in SQUID_CONF
    assert "http_access deny connect_method !ssl_port" in SQUID_CONF


def test_capture_seccomp_profile_parses_and_records_source() -> None:
    profile = json.loads(SECCOMP.read_text())
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    assert profile["syscalls"]
    assert all(entry.get("names") for entry in profile["syscalls"])

    readme = (REPO_ROOT / "deploy" / "capture" / "README.md").read_text()
    assert "microsoft/playwright" in readme
    assert "ae935a43d9e376e4759548f6b3c6905c7b282333" in readme
    assert "--no-sandbox" in readme


def test_squid_conf_has_no_hostname_allowlist_to_drift() -> None:
    for line in SQUID_CONF.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "acl" and parts[2] == "dstdomain":
            raise AssertionError("hostname ACLs drift from destination checks at connect time")
