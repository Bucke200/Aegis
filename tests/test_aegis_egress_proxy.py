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
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "fc00::/7",
    "fe80::/10",
}

SQUID_IMAGE_PIN = "ubuntu/squid:6.6-24.04_edge@sha256:d9c34c5ab74c6dd41cf1070d9b4221aac072e67e983527ca2d41512958f77506"


def _acl_values(name: str) -> list[str]:
    values: list[str] = []
    for line in SQUID_CONF.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "acl" and parts[1] == name:
            values.extend(parts[3:])
    return values


def test_squid_blocked_destinations_equal_d08_exactly() -> None:
    blocked = {str(ipaddress.ip_network(value, strict=False)) for value in _acl_values("blocked_dst")}
    expected = {str(ipaddress.ip_network(value, strict=False)) for value in EXPECTED_BLOCKED}
    assert blocked == expected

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


def test_squid_denies_cache_manager_before_allows() -> None:
    lines = SQUID_CONF.splitlines()
    assert _acl_values("manager") == ["cache_object"]
    deny_manager = lines.index("http_access deny manager")
    first_allow = next(index for index, line in enumerate(lines) if line.startswith("http_access allow"))
    assert deny_manager < first_allow


def test_squid_restricts_clients_to_capture_net_subnet() -> None:
    values = {str(ipaddress.ip_network(value, strict=False)) for value in _acl_values("capture_net")}
    assert values == {"172.28.0.0/16"}
    lines = SQUID_CONF.splitlines()
    deny_other_srcs = lines.index("http_access deny !capture_net")
    allow_capture_net = lines.index("http_access allow capture_net")
    assert deny_other_srcs < allow_capture_net
    assert "http_access allow all" not in SQUID_CONF


def test_compose_pins_squid_image_and_capture_net_subnet() -> None:
    compose = (REPO_ROOT / "docker-compose.yml").read_text()
    assert SQUID_IMAGE_PIN in compose
    assert "ubuntu/squid:latest" not in compose
    assert "subnet: 172.28.0.0/16" in compose


def test_capture_seccomp_profile_parses_and_records_source() -> None:
    profile = json.loads(SECCOMP.read_text())
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    assert profile["syscalls"]
    assert all(entry.get("names") for entry in profile["syscalls"])

    readme = (REPO_ROOT / "deploy" / "capture" / "README.md").read_text()
    assert "microsoft/playwright" in readme
    assert "ae935a43d9e376e4759548f6b3c6905c7b282333" in readme
    assert "chromium_sandbox=True" in readme


def test_squid_conf_has_no_hostname_allowlist_to_drift() -> None:
    for line in SQUID_CONF.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "acl" and parts[2] == "dstdomain":
            raise AssertionError("hostname ACLs drift from destination checks at connect time")
