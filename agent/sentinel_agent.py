#!/usr/bin/env python3
"""Reads the SSH log on a server and reports login attempts to SSH Sentinel.

Uses only the Python standard library, so it can be copied to any server.
"""

import argparse
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from datetime import datetime, timezone

# The username is whatever the attacker typed and may contain spaces or even
# " from ", so the address is read from the fixed text at the end of the line.
LOGIN = re.compile(
    r"sshd(?:-session)?\[\d+\]: "
    r"(?P<result>Failed|Accepted) (?P<method>\S+) for "
    r"(?P<invalid>invalid user )?(?P<username>.*) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port \d+ ssh2(?:: .*)?$"
)
REPEATED = re.compile(
    r"sshd(?:-session)?\[\d+\]: message repeated (?P<count>\d+) times: \[ (?P<text>.*)\]$"
)
MAX_QUEUE = 10_000
BATCH = 200
HEARTBEAT_SECONDS = 60


def parse_line(line):
    """Return the login attempts in one log line. Most lines have none."""
    line = line.rstrip("\r\n")
    count = 1
    repeated = REPEATED.search(line)
    if repeated:
        count = min(int(repeated["count"]), 100)
        line = "sshd[0]: " + repeated["text"]
    match = LOGIN.search(line)
    if not match:
        return []
    try:
        ip = str(ipaddress.ip_address(match["ip"]))
    except ValueError:
        return []
    failed = match["result"] == "Failed"
    # SSH clients offer several keys before one works, so a failed key is normal.
    if failed and match["method"] not in ("password", "keyboard-interactive/pam"):
        return []
    return [
        {
            "event_id": str(uuid.uuid4()),
            "kind": "failed" if failed else "accepted",
            "ip": ip,
            "username": match["username"],
            "invalid_user": bool(match["invalid"]),
            "time": datetime.now(timezone.utc).isoformat(),
        }
        for _ in range(count)
    ]


class LogFollower:
    """Reads new lines from a log, including after it is rotated or cleared."""

    def __init__(self, path):
        self.path = path
        self.partial = ""
        self.file = None
        self._open(at_end=True)

    def _open(self, at_end=False):
        if self.file:
            self.file.close()
        self.file = open(self.path, encoding="utf-8", errors="replace")
        if at_end:
            self.file.seek(0, os.SEEK_END)

    def lines(self):
        yield from self._read()
        try:
            current = os.stat(self.path)
        except FileNotFoundError:
            return  # mid-rotation, so try again on the next pass
        opened = os.fstat(self.file.fileno())
        if current.st_ino != opened.st_ino or current.st_size < self.file.tell():
            self.partial = ""
            self._open()
            yield from self._read()

    def _read(self):
        chunk = self.partial + self.file.read()
        *complete, self.partial = chunk.split("\n")
        yield from complete


class Sender:
    """Sends events in batches and keeps them if the server cannot be reached."""

    def __init__(self, url, key):
        self.url = url.rstrip("/") + "/api/v1/events"
        self.key = key
        self.queue = deque(maxlen=MAX_QUEUE)
        self.retry_at = 0
        self.delay = 1
        self.last_sent = 0

    def flush(self):
        now = time.monotonic()
        due = self.queue or now - self.last_sent >= HEARTBEAT_SECONDS or not self.last_sent
        if not due or now < self.retry_at:
            return
        batch = [self.queue[i] for i in range(min(BATCH, len(self.queue)))]
        request = urllib.request.Request(
            self.url,
            data=json.dumps({"events": batch}).encode(),
            headers={
                "Authorization": f"Bearer {self.key}",
                "Content-Type": "application/json",
            },
        )
        try:
            urllib.request.urlopen(request, timeout=10).close()
        except urllib.error.HTTPError as error:
            if error.code == 401:
                sys.exit("The server rejected the API key. Check SENTINEL_KEY.")
            self._wait(error)
            return
        except OSError as error:
            self._wait(error)
            return
        for _ in batch:
            self.queue.popleft()
        self.delay = 1
        self.last_sent = now

    def _wait(self, error):
        print(
            f"Could not send ({error}). {len(self.queue)} events waiting, "
            f"next try in {self.delay} s",
            file=sys.stderr,
            flush=True,
        )
        self.retry_at = time.monotonic() + self.delay
        self.delay = min(self.delay * 2, 60)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", default="/var/log/auth.log", help="SSH log to read")
    parser.add_argument("--url", default=os.environ.get("SENTINEL_URL"))
    args = parser.parse_args()
    key = os.environ.get("SENTINEL_KEY")
    if not (args.url and key):
        parser.error("set SENTINEL_URL and SENTINEL_KEY")

    follower = LogFollower(args.log)
    sender = Sender(args.url, key)
    print(f"Watching {args.log}", flush=True)
    while True:
        for line in follower.lines():
            for event in parse_line(line):
                print(f"{event['kind']:8} {event['username']!r} from {event['ip']}", flush=True)
                sender.queue.append(event)
        sender.flush()
        time.sleep(1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
