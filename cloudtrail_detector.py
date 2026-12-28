#!/usr/bin/env python3
"""CloudTrail Threat Detector - find risky activity in AWS CloudTrail log files.

Input: a CloudTrail .json or .json.gz file, or a folder of them. Works offline, no AWS access needed.
"""
import argparse
import gzip
import json
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

RULES = {
    "StopLogging": ("critical", "T1562.008", "CloudTrail logging stopped"),
    "DeleteTrail": ("critical", "T1562.008", "CloudTrail trail deleted"),
    "DeleteDetector": ("critical", "T1562.001", "GuardDuty detector deleted"),
    "DeleteFlowLogs": ("high", "T1562.008", "VPC flow logs deleted"),
    "CreateAccessKey": ("medium", "T1098.001", "access key created"),
    "CreateLoginProfile": ("medium", "T1098", "console password created for a user"),
    "DeactivateMFADevice": ("high", "T1556.006", "MFA turned off for a user"),
}
PUBLIC = {"0.0.0.0/0", "::/0"}
ADMIN_PORTS = {22, 3389, 3306, 5432, 6379, 27017}


def who(e):
    u = e.get("userIdentity") or {}
    return u.get("arn") or u.get("userName") or u.get("type") or "unknown"


def alert(e, severity, technique, text):
    return {"time": e["eventTime"], "severity": severity, "technique": technique, "text": text, "who": who(e),
            "ip": e.get("sourceIPAddress", "?"), "region": e.get("awsRegion", "?")}


def open_ports(params):
    """Admin or database ports opened to the whole internet by a security group rule."""
    for rule in (params.get("ipPermissions") or {}).get("items", []):
        ranges = {x.get("cidrIp") for x in (rule.get("ipRanges") or {}).get("items", [])}
        ranges |= {x.get("cidrIpv6") for x in (rule.get("ipv6Ranges") or {}).get("items", [])}
        if ranges & PUBLIC:
            if str(rule.get("ipProtocol")) == "-1":
                return ["all ports"]
            low, high = rule.get("fromPort", 0), rule.get("toPort", 65535)
            ports = [str(p) for p in sorted(ADMIN_PORTS) if low <= p <= high]
            if ports:
                return ports
    return []


def check_event(e):
    name, params = e.get("eventName"), e.get("requestParameters") or {}
    if name == "ConsoleLogin":
        success = (e.get("responseElements") or {}).get("ConsoleLogin") == "Success"
        if success and (e.get("userIdentity") or {}).get("type") == "Root":
            yield alert(e, "high", "T1078.004", "root account logged in to the console")
        # For single sign-on (AssumedRole), MFA happens at the identity provider, so only IAM users and root count
        elif (success and (e.get("additionalEventData") or {}).get("MFAUsed") == "No"
              and (e.get("userIdentity") or {}).get("type") == "IAMUser"):
            yield alert(e, "medium", "T1078.004", "console login without MFA")
        return
    if e.get("errorCode"):
        return
    if name in RULES:
        yield alert(e, *RULES[name])
    elif name in ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy") and str(params.get("policyArn", "")).endswith("/AdministratorAccess"):
        yield alert(e, "high", "T1098.003", "AdministratorAccess policy attached")
    elif name == "AuthorizeSecurityGroupIngress":
        ports = open_ports(params)
        if ports:
            yield alert(e, "high", "T1562.007", f"opened to the internet: {', '.join(ports)}")
    elif name in ("DeleteBucketPublicAccessBlock", "DeletePublicAccessBlock"):
        yield alert(e, "high", "T1562", "S3 public access protection removed")


def bursts(events, denied=10, failed=5, window=10):
    """Many denied API calls (someone exploring) or many failed console logins (brute force)."""
    groups = defaultdict(list)
    for e in events:
        if str(e.get("errorCode", "")).endswith(("AccessDenied", "AccessDeniedException", "UnauthorizedOperation")):
            groups["denied", who(e)].append(e)
        elif e.get("eventName") == "ConsoleLogin" and (e.get("responseElements") or {}).get("ConsoleLogin") == "Failure":
            groups["failed", e.get("sourceIPAddress")].append(e)
    for (kind, _), items in groups.items():
        need = denied if kind == "denied" else failed
        times = [datetime.fromisoformat(e["eventTime"].replace("Z", "+00:00")) for e in items]
        for i in range(len(items) - need + 1):
            if times[i + need - 1] - times[i] <= timedelta(minutes=window):
                text = (f"{need}+ denied API calls in {window} minutes: possible discovery" if kind == "denied"
                        else f"{need}+ failed console logins in {window} minutes")
                yield alert(items[i + need - 1], "high", "T1580" if kind == "denied" else "T1110", text)
                break


def detect(events):
    events = sorted(events, key=lambda e: e["eventTime"])
    return sorted([a for e in events for a in check_event(e)] + list(bursts(events)), key=lambda a: a["time"])


def load(target):
    target = Path(target)
    for path in [target] if target.is_file() else sorted([*target.rglob("*.json"), *target.rglob("*.json.gz")]):
        with (gzip.open if path.suffix == ".gz" else open)(path, "rt", encoding="utf-8") as f:
            yield from json.load(f).get("Records", [])


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("target")
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    if not Path(a.target).exists():
        p.error(f"{a.target} not found")
    alerts = detect(load(a.target))
    if a.json:
        print(json.dumps(alerts, indent=2))
        return
    for x in alerts:
        print(f"{x['time']}  [{x['severity'].upper()}] {x['technique']}  {x['text']}\n    by {x['who']} from {x['ip']} ({x['region']})")
    print(f"{len(alerts)} alert(s)")


if __name__ == "__main__":
    main()
