#!/usr/bin/env python3
"""Fail2ban action hook for the Day 5 lab.

Usage: lab_alert.py ban|unban JAIL IP FAILURES

Records each ban or unban as one JSON line in /var/log/lab-alerts.jsonl and
sends a one-line alert to the system journal (journalctl -t lab-alert).
Every argument is validated, because Fail2ban runs this as root."""

import datetime
import ipaddress
import json
import os
import sys
import syslog

ALERT_LOG = "/var/log/lab-alerts.jsonl"
ACCESS_LOG = "/var/log/nginx/lab-access.log"


def recent_paths(ip, n=5):
    """Last n request paths (no query strings) this IP sent, from the lab log."""
    paths = []
    try:
        with open(ACCESS_LOG, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.startswith(ip + " "):
                    continue
                parts = line.split('"')
                if len(parts) > 1:
                    request = parts[1].split(" ")
                    if len(request) > 1:
                        paths.append(request[1].split("?")[0])
    except OSError:
        pass
    return paths[-n:]


def main(argv):
    if len(argv) != 5 or argv[1] not in ("ban", "unban"):
        print("usage: lab_alert.py ban|unban JAIL IP FAILURES", file=sys.stderr)
        return 2
    event, jail, ip, failures = argv[1:5]
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        print("refusing: not an IP address", file=sys.stderr)
        return 2
    jail = "".join(c for c in jail if c.isalnum() or c in "-_")[:40]
    failures = failures if failures.isdigit() else "?"
    alert = {
        "time": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "event": event,
        "jail": jail,
        "ip": ip,
        "failures": failures,
        "recent_paths": recent_paths(ip) if event == "ban" else [],
    }
    fd = os.open(ALERT_LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(alert, sort_keys=True) + chr(10))
    syslog.openlog("lab-alert", 0, syslog.LOG_AUTH)
    level = syslog.LOG_WARNING if event == "ban" else syslog.LOG_NOTICE
    syslog.syslog(level, f"{event.upper()} {ip} jail={jail} failures={failures} paths={','.join(alert['recent_paths'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
