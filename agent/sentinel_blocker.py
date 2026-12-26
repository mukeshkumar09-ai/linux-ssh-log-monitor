#!/usr/bin/env python3
"""Blocks attackers from SSH on this server, using the shared blocklist.

It only touches its own firewall table and only the SSH port. Every block lasts
10 minutes and is renewed while the address stays on the list, so if this
program or the website stops, the blocks disappear by themselves.
"""

import argparse
import ipaddress
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

TABLE = "ssh_sentinel"
BLOCK_SECONDS = 600
REFRESH_SECONDS = 60
MAX_BLOCKS = 10_000


def parse_networks(text):
    """Read addresses or ranges such as "203.0.113.7, 10.0.0.0/8"."""
    return [
        ipaddress.ip_network(part, strict=False)
        for part in text.replace(",", " ").split()
    ]


def choose(lines, never_block):
    """Return the addresses that are valid and safe to block."""
    chosen = set()
    for line in lines:
        try:
            ip = ipaddress.ip_address(line.strip())
        except ValueError:
            continue
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            continue
        if any(ip in network for network in never_block):
            continue
        chosen.add(ip)
    return sorted(chosen, key=lambda ip: (ip.version, ip))[:MAX_BLOCKS]


def ruleset(addresses, port):
    """The complete table. nft applies it in one step, or not at all."""

    def block_set(version):
        elements = ", ".join(
            f"{ip} timeout {BLOCK_SECONDS}s" for ip in addresses if ip.version == version
        )
        return (
            f"  set v{version} {{\n    type ipv{version}_addr\n    flags timeout\n"
            + (f"    elements = {{ {elements} }}\n" if elements else "")
            + "  }\n"
        )

    return (
        f"table inet {TABLE}\n"
        f"delete table inet {TABLE}\n"
        f"table inet {TABLE} {{\n"
        + block_set(4)
        + block_set(6)
        + "  chain input {\n"
        "    type filter hook input priority -10; policy accept;\n"
        f"    ip saddr @v4 tcp dport {port} drop\n"
        f"    ip6 saddr @v6 tcp dport {port} drop\n"
        "  }\n"
        "}\n"
    )


def fetch(url, key):
    request = urllib.request.Request(
        url.rstrip("/") + "/api/v1/blocklist",
        headers={"Authorization": f"Bearer {key}", "User-Agent": "ssh-sentinel/2"},
    )
    with urllib.request.urlopen(request, timeout=90) as response:
        return response.read().decode().splitlines()


def apply(rules):
    subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=int(os.environ.get("SSH_PORT") or 22))
    parser.add_argument("--dry-run", action="store_true", help="show the rules and stop")
    parser.add_argument("--clear", action="store_true", help="remove every block and stop")
    args = parser.parse_args()
    if args.clear:
        apply(f"table inet {TABLE}\ndelete table inet {TABLE}\n")
        return
    url, key = os.environ.get("SENTINEL_URL"), os.environ.get("SENTINEL_KEY")
    if not (url and key):
        parser.error("set SENTINEL_URL and SENTINEL_KEY")
    never_block = parse_networks(os.environ.get("SENTINEL_NEVER_BLOCK", ""))

    previous = None
    while True:
        try:
            addresses = choose(fetch(url, key), never_block)
            if args.dry_run:
                print(ruleset(addresses, args.port), end="")
                return
            apply(ruleset(addresses, args.port))
            if addresses != previous:
                print(f"Blocking {len(addresses)} addresses from port {args.port}", flush=True)
                previous = addresses
        except urllib.error.HTTPError as error:
            if error.code == 401:
                sys.exit("The server rejected the API key. Check SENTINEL_KEY.")
            print(f"Could not get the blocklist: {error}", file=sys.stderr, flush=True)
        except OSError as error:
            print(f"Could not get the blocklist: {error}", file=sys.stderr, flush=True)
        except subprocess.CalledProcessError:
            print("nft refused the rules", file=sys.stderr, flush=True)
        time.sleep(REFRESH_SECONDS)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
