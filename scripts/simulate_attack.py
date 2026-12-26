"""Writes made-up SSH log lines to a file, to try the project safely.

It never connects to anything. The addresses are reserved for documentation.
"""

import argparse
import random
import time
from datetime import datetime

NAMES = ["root", "admin", "test", "ubuntu", "oracle", "postgres"]


def line(result, user, ip, invalid=False):
    stamp = datetime.now().strftime("%b %d %H:%M:%S")
    who = f"invalid user {user}" if invalid else user
    return (
        f"{stamp} demo sshd[{random.randint(1000, 9999)}]: {result} password "
        f"for {who} from {ip} port {random.randint(1024, 65535)} ssh2\n"
    )


def scenario(name):
    if name == "typo":
        yield line("Failed", "deploy", "198.51.100.7")
        yield line("Accepted", "deploy", "198.51.100.7")
    elif name == "bruteforce":
        for user in NAMES:
            yield line("Failed", user, "203.0.113.50", invalid=user != "root")
    elif name == "breakin":
        for _ in range(6):
            yield line("Failed", "deploy", "192.0.2.99")
        yield line("Accepted", "deploy", "192.0.2.99")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=["typo", "bruteforce", "breakin"])
    parser.add_argument("--log", default="demo_auth.log")
    parser.add_argument("--delay", type=float, default=1)
    args = parser.parse_args()
    for text in scenario(args.scenario):
        with open(args.log, "a") as log:
            log.write(text)
        print(text, end="", flush=True)
        time.sleep(args.delay)


if __name__ == "__main__":
    main()
