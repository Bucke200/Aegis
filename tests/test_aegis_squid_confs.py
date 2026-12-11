"""Static checks on the production and test Squid configurations.

These run without Docker. The test configuration (WP-17 slice layer)
allows the fixture host by name before the private-range deny and
allows host-side test clients, while the production configuration
must never gain those allows.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

from aegis.common.safe_fetch import BLOCKED_NETWORKS

REPO_ROOT = Path(__file__).resolve().parents[1]
PRODUCTION_CONF = REPO_ROOT / "deploy" / "egress-proxy" / "squid.conf"
TEST_CONF = REPO_ROOT / "deploy" / "egress-proxy" / "squid.test.conf"

PRIVATE_OR_METADATA_CIDRS = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.169.254/32",
)


def _lines(path: Path) -> list[str]:
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _access_line_index(lines: list[str], directive: str, acl: str) -> int:
    for index, line in enumerate(lines):
        parts = line.split()
        if parts[:3] == ["http_access", directive, acl]:
            return index
    raise AssertionError(f"http_access {directive} {acl} not found")


def _blocked_dst_networks(lines: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for line in lines:
        parts = line.split()
        if len(parts) == 3 and parts[:2] == ["acl", "blocked_dst"] and parts[2] == "dst":
            continue
        if len(parts) == 4 and parts[:3] == ["acl", "blocked_dst", "dst"]:
            networks.append(ipaddress.ip_network(parts[3]))
    return networks


def test_test_conf_allows_fixture_host_by_name_before_private_deny() -> None:
    lines = _lines(TEST_CONF)
    assert "acl fixture_hosts dstdomain fixture-web" in lines
    allow_fixture = _access_line_index(lines, "allow", "fixture_hosts")
    deny_blocked = _access_line_index(lines, "deny", "blocked_dst")
    assert allow_fixture < deny_blocked
    assert "acl test_clients src 172.16.0.0/12" in lines
    allow_test_clients = _access_line_index(lines, "allow", "test_clients")
    assert deny_blocked < allow_test_clients


def test_test_conf_allows_test_clients_before_capture_net_deny() -> None:
    lines = _lines(TEST_CONF)
    allow_test_clients = _access_line_index(lines, "allow", "test_clients")
    deny_not_capture = _access_line_index(lines, "deny", "!capture_net")
    assert allow_test_clients < deny_not_capture


def test_production_conf_has_no_fixture_or_test_client_allow() -> None:
    text = PRODUCTION_CONF.read_text(encoding="utf-8").lower()
    assert "fixture" not in text
    assert "test_clients" not in text
    lines = _lines(PRODUCTION_CONF)
    assert "acl capture_net src 172.28.0.0/16" in lines
    assert _access_line_index(lines, "allow", "capture_net") > _access_line_index(lines, "deny", "!capture_net")


def test_both_confs_deny_manager_and_block_private_ranges() -> None:
    for path in (PRODUCTION_CONF, TEST_CONF):
        lines = _lines(path)
        _access_line_index(lines, "deny", "manager")
        _access_line_index(lines, "deny", "all")
        blocked = _blocked_dst_networks(lines)
        for cidr in PRIVATE_OR_METADATA_CIDRS:
            network = ipaddress.ip_network(cidr)
            assert any(
                network.subnet_of(candidate) or candidate == network for candidate in blocked if candidate.version == 4
            ), f"{path.name} does not block {cidr}"
        assert any(ipaddress.ip_address("169.254.169.254") in network for network in blocked)


def test_fixture_net_is_allowed_by_both_policies() -> None:
    fixture_ip = ipaddress.ip_address("203.0.113.10")
    fixture_net = ipaddress.ip_network("203.0.113.0/24")
    assert not any(fixture_net.subnet_of(network) for network in BLOCKED_NETWORKS if network.version == 4)
    assert not any(fixture_ip in network for network in BLOCKED_NETWORKS)
    for path in (PRODUCTION_CONF, TEST_CONF):
        blocked = _blocked_dst_networks(_lines(path))
        assert not any(fixture_ip in network for network in blocked), f"{path.name} blocks the fixture_net address"
