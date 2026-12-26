import shutil
import subprocess

import pytest

from agent.sentinel_blocker import choose, parse_networks, ruleset


def test_unsafe_addresses_are_never_blocked():
    lines = ["127.0.0.1", "::1", "0.0.0.0", "203.0.113.7", "10.1.2.3", "8.8.8.8",
             "junk; flush ruleset", "8.8.8.8", ""]
    never = parse_networks("203.0.113.7, 10.0.0.0/8")
    assert [str(ip) for ip in choose(lines, never)] == ["8.8.8.8"]


def test_only_ssh_is_blocked():
    rules = ruleset(choose(["8.8.8.8", "2001:db8::5"], []), 2222)
    assert rules.count("drop") == 2
    assert rules.count("tcp dport 2222 drop") == 2
    assert "timeout 600s" in rules


@pytest.mark.parametrize("lines", [[], ["8.8.8.8", "2001:db8::5"]])
def test_the_firewall_accepts_the_rules(lines):
    isolated = ["unshare", "--net", "--map-root-user", "nft", "-f", "-"]
    if not shutil.which("nft") or subprocess.run(isolated, input="", text=True).returncode:
        pytest.skip("needs nft and an isolated network")
    subprocess.run(isolated, input=ruleset(choose(lines, []), 22), text=True, check=True)
