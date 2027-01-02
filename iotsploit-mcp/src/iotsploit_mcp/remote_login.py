"""Operator-only terminal sign-in directly to the local Django process."""

import argparse
from getpass import getpass
from pathlib import Path

from iotsploit_mcp.adapters.django_http_client import DjangoHttpClient


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    targets = parser.add_subparsers(dest="transport", required=True)
    ssh = targets.add_parser("ssh")
    ssh.add_argument("host")
    ssh.add_argument("user")
    ssh.add_argument("--port", type=int, default=22)
    ssh.add_argument("--key", type=Path)
    adb = targets.add_parser("adb")
    adb.add_argument("serial")
    adb.add_argument("--host")
    adb.add_argument("--port", type=int)
    usb = targets.add_parser("iotsploit-usb")
    usb.add_argument("host")
    usb.add_argument("--port", type=int, default=5025)
    login = vars(parser.parse_args())
    if login["transport"] == "adb":
        if login.get("host") is None:
            login.pop("host", None)
        if login.get("port") is None:
            login.pop("port", None)
    if login["transport"] == "ssh":
        key = login.pop("key")
        if key:
            login["key"] = key.read_text(encoding="utf-8")
            login["passphrase"] = getpass("Key passphrase (enter if none): ") or None
        else:
            login["password"] = getpass("SSH password: ")
    result = DjangoHttpClient.from_env().remote("login", **login)
    if "ticket" not in result:
        raise SystemExit(result.get("error", "Login failed"))
    print("Single-use remote_open ticket (60 seconds):", result["ticket"])


if __name__ == "__main__":
    main()
