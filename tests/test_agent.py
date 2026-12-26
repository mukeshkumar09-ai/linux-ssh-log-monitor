import os

import pytest

from agent.sentinel_agent import LogFollower, LogParser, Sender


def parse_line(line):
    return LogParser().parse(line)


PREFIX = "Dec 26 21:00:00 web sshd[812]: "


@pytest.mark.parametrize(
    "text, username, ip, kind",
    [
        ("Failed password for root from 203.0.113.5 port 22 ssh2", "root", "203.0.113.5", "failed"),
        ("Failed password for invalid user bob from 2001:db8::1 port 22 ssh2", "bob", "2001:db8::1", "failed"),
        ("Accepted publickey for deploy from 203.0.113.5 port 22 ssh2: RSA SHA256:x", "deploy", "203.0.113.5", "accepted"),
        # An attacker can put a fake address in the username.
        ("Failed password for invalid user x from 1.1.1.1 port 1 ssh2 from 203.0.113.5 port 22 ssh2",
         "x from 1.1.1.1 port 1 ssh2", "203.0.113.5", "failed"),
    ],
)
def test_login_lines(text, username, ip, kind):
    (event,) = parse_line(PREFIX + text)
    assert (event["username"], event["ip"], event["kind"]) == (username, ip, kind)


def test_newer_openssh_name():
    line = "2026-12-26T21:00:00+05:30 web sshd-session[9]: Failed password for root from 203.0.113.5 port 22 ssh2"
    assert len(parse_line(line)) == 1


def test_repeated_message():
    text = "message repeated 3 times: [ Failed password for root from 203.0.113.5 port 22 ssh2]"
    assert len(parse_line(PREFIX + text)) == 3


@pytest.mark.parametrize(
    "line",
    [
        PREFIX + "Failed publickey for root from 203.0.113.5 port 22 ssh2: RSA SHA256:x",
        PREFIX + "Connection closed by 203.0.113.5 port 22",
        "Dec 26 21:00:00 web sudo: Failed password for root from 203.0.113.5 port 22 ssh2",
    ],
)
def test_other_lines_are_ignored(line):
    assert parse_line(line) == []


def test_follower_handles_partial_lines_and_rotation(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("old\n")
    follower = LogFollower(path)
    with open(path, "a") as log:
        log.write("one\ntw")
    assert list(follower.lines()) == ["one"]
    with open(path, "a") as log:
        log.write("o\n")
    os.rename(path, tmp_path / "auth.log.1")
    path.write_text("three\n")
    assert list(follower.lines()) == ["two", "three"]


def test_events_are_kept_when_the_server_is_down():
    sender = Sender("http://127.0.0.1:1", "key")
    sender.queue.append({"event_id": "x"})
    sender.flush()
    assert len(sender.queue) == 1
    assert sender.delay == 2


def count(*lines):
    parser = LogParser()
    return [e["username"] for text in lines for e in parser.parse(PREFIX + text)]


def test_key_only_server():
    assert count(
        "Invalid user oracle from 203.0.113.5 port 22",
        "Connection closed by invalid user oracle 203.0.113.5 port 22 [preauth]",
    ) == ["oracle"]
    assert count(
        "Received disconnect from 203.0.113.5 port 22:11: Bye Bye [preauth]",
        "Disconnected from authenticating user root 203.0.113.5 port 22 [preauth]",
    ) == ["root"]


def test_password_attempts_are_counted_once():
    failed = "Failed password for invalid user bob from 203.0.113.5 port 22 ssh2"
    closed = "Connection closed by authenticating user root 203.0.113.5 port 22 [preauth]"
    assert count("Invalid user bob from 203.0.113.5 port 22", failed, failed) == ["bob"] * 2
    root = "Failed password for root from 203.0.113.5 port 22 ssh2"
    assert count(root, root, closed) == ["root"] * 2
    assert count(
        "Invalid user bob from 203.0.113.5 port 22",
        f"message repeated 3 times: [ {failed}]",
    ) == ["bob"] * 3


def test_normal_login_is_not_a_failure():
    assert count(
        "Accepted publickey for deploy from 203.0.113.5 port 22 ssh2: RSA SHA256:x",
        "Disconnected from user deploy 203.0.113.5 port 22",
    ) == ["deploy"]
