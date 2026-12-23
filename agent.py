#!/usr/bin/env python3
"""
AWS Security & Cost Agent

A cost-free, read-only checker for common AWS security misconfigurations
and cost waste. The demo mode runs anywhere with only the Python standard
library -- no AWS account, no API keys, no paid services.

Usage:
    python3 agent.py --demo              # fictional sample data (stdlib only)
    python3 agent.py --demo --json       # machine-readable report
    python3 agent.py --demo --explain    # + optional local Ollama explanation
    python3 agent.py --aws               # real account, read-only (needs boto3)
    python3 agent.py --aws --region ap-south-1

Author: J Siva Jegathesan
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

# --------------------------------------------------------------------------
# Findings & severity
# --------------------------------------------------------------------------

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 3}

# Ports that should never be reachable from the whole internet.
SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch",
}


@dataclass
class Finding:
    check: str
    resource: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    title: str
    explanation: str  # plain English: why this matters
    remediation: str  # concrete fix steps
    estimated_monthly_waste_usd: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------
# Checks -- each takes the collected data dict and returns findings.
# Data shape (demo JSON and live AWS collection both produce this):
#   account:          {"alias": str, "root_mfa_enabled": bool}
#   s3_buckets:       [{"name": str, "public": bool}]
#   security_groups:  [{"id": str, "name": str,
#                       "ingress": [{"cidr": str, "from_port": int|None,
#                                    "to_port": int|None, "protocol": str}]}]
#   ebs_volumes:      [{"id": str, "encrypted": bool, "size_gb": number,
#                       "type": str, "state": str, "attached": bool,
#                       "monthly_cost_usd": number (optional)}]
#   ec2_instances:    [{"id": str, "name": str, "type": str, "state": str,
#                       "avg_cpu_percent_7d": number|None,
#                       "monthly_cost_usd": number (optional)}]
#   elastic_ips:      [{"id": str, "associated": bool}]
#   snapshots:        [{"id": str, "age_days": int, "size_gb": number}]
# --------------------------------------------------------------------------


def check_public_s3(data: dict) -> list[Finding]:
    findings = []
    for bucket in data.get("s3_buckets", []):
        if bucket.get("public"):
            findings.append(Finding(
                check="public_s3_bucket",
                resource=bucket.get("name", "unknown-bucket"),
                severity="CRITICAL",
                title="S3 bucket is publicly accessible",
                explanation=(
                    "Anyone on the internet can potentially list or download "
                    "objects in this bucket. Public buckets are a leading cause "
                    "of accidental data leaks."
                ),
                remediation=(
                    "Enable S3 Block Public Access at bucket and account level, "
                    "remove public ACLs/bucket-policy statements, and serve "
                    "content through CloudFront or pre-signed URLs instead."
                ),
            ))
    return findings


def check_open_security_groups(data: dict) -> list[Finding]:
    findings = []
    for sg in data.get("security_groups", []):
        for rule in sg.get("ingress", []):
            if rule.get("cidr") not in ("0.0.0.0/0", "::/0"):
                continue
            from_port, to_port = rule.get("from_port"), rule.get("to_port")
            protocol = str(rule.get("protocol", "")).lower()
            resource = f"{sg.get('id', 'sg-unknown')} ({sg.get('name', 'unnamed')})"

            if protocol in ("-1", "all") or (from_port == 0 and to_port == 65535):
                severity, title = "CRITICAL", "Security group allows ALL traffic from the internet"
                detail = "Every port on attached resources is reachable from anywhere."
            elif from_port is not None and to_port is not None and any(
                from_port <= p <= to_port for p in SENSITIVE_PORTS
            ):
                exposed = [f"{SENSITIVE_PORTS[p]} ({p})" for p in SENSITIVE_PORTS
                           if from_port <= p <= to_port]
                severity = "CRITICAL"
                title = f"Sensitive port open to the internet: {', '.join(exposed)}"
                detail = ("Admin/database ports open to 0.0.0.0/0 are scanned "
                          "constantly and brute-forced within minutes.")
            elif from_port in (80, 443) and from_port == to_port:
                severity, title = "LOW", f"Web port {from_port} open to the internet"
                detail = ("Normal for a public website, but confirm this is "
                          "intentional and fronted by a load balancer/WAF.")
            else:
                severity = "HIGH"
                title = f"Port {from_port}-{to_port} open to the internet"
                detail = "Unrestricted ingress widens the attack surface for no benefit."

            findings.append(Finding(
                check="open_security_group",
                resource=resource,
                severity=severity,
                title=title,
                explanation=f"{detail} Rule: {rule.get('cidr')} -> "
                            f"{protocol or 'tcp'} {from_port}-{to_port}.",
                remediation=(
                    "Restrict the source CIDR to your office/VPN range, or remove "
                    "the rule entirely and use AWS Systems Manager Session Manager "
                    "(for SSH/RDP) or a bastion/VPN. Put databases in private "
                    "subnets with security-group-to-security-group rules."
                ),
            ))
    return findings


def check_unencrypted_ebs(data: dict) -> list[Finding]:
    findings = []
    for vol in data.get("ebs_volumes", []):
        if not vol.get("encrypted", True):
            findings.append(Finding(
                check="unencrypted_ebs_volume",
                resource=vol.get("id", "vol-unknown"),
                severity="HIGH",
                title="EBS volume is not encrypted",
                explanation=(
                    "Data on this volume is stored in plaintext. If a snapshot "
                    "is shared or the volume is detached and copied, its contents "
                    "can be read without any key."
                ),
                remediation=(
                    "Enable EBS encryption by default in the region, then migrate: "
                    "snapshot the volume, copy the snapshot with encryption on, "
                    "create a new encrypted volume from it, and swap it in."
                ),
            ))
    return findings


def check_root_mfa(data: dict) -> list[Finding]:
    account = data.get("account", {})
    # Only flag when we positively know MFA is off; unknown stays silent.
    if account.get("root_mfa_enabled") is False:
        return [Finding(
            check="root_mfa_disabled",
            resource=f"account:{account.get('alias', 'root')}",
            severity="CRITICAL",
            title="Root account MFA is disabled",
            explanation=(
                "The root user can do anything in the account, including "
                "closing it and deleting every resource. Without MFA, one "
                "leaked password is a total account takeover."
            ),
            remediation=(
                "Sign in as root once, enable a hardware or virtual MFA device "
                "under IAM > Security credentials, delete any root access keys, "
                "then stop using root for daily work -- use IAM Identity Center "
                "users/roles instead."
            ),
        )]
    return []


def check_idle_and_oversized(data: dict) -> list[Finding]:
    findings = []
    for inst in data.get("ec2_instances", []):
        if inst.get("state") != "running":
            continue
        cpu = inst.get("avg_cpu_percent_7d")
        if cpu is None:
            continue  # no metrics -> no opinion
        monthly = float(inst.get("monthly_cost_usd") or 0)
        name = inst.get("name") or inst.get("id", "i-unknown")
        resource = f"{inst.get('id', 'i-unknown')} ({name}, {inst.get('type', '?')})"
        if cpu < 5:
            findings.append(Finding(
                check="idle_ec2_instance",
                resource=resource,
                severity="MEDIUM",
                title=f"Idle EC2 instance (avg CPU {cpu:g}% over 7 days)",
                explanation=(
                    "This instance is running -- and billing -- around the clock "
                    "while doing almost no work."
                ),
                remediation=(
                    "Confirm with the owner, snapshot any needed data, then stop "
                    "or terminate it. For occasional jobs, schedule start/stop "
                    "or move the workload to Lambda/Fargate."
                ),
                estimated_monthly_waste_usd=round(monthly, 2),
            ))
        elif cpu < 15:
            findings.append(Finding(
                check="oversized_ec2_instance",
                resource=resource,
                severity="LOW",
                title=f"Oversized EC2 instance (avg CPU {cpu:g}% over 7 days)",
                explanation=(
                    "Utilisation is low enough that a smaller instance type "
                    "would very likely handle the load."
                ),
                remediation=(
                    "Check memory/network headroom and peak (not just average) "
                    "CPU, then downsize one step or move to a Graviton type. "
                    "AWS Compute Optimizer gives free right-sizing advice."
                ),
                # One size down is roughly half the price.
                estimated_monthly_waste_usd=round(monthly / 2, 2),
            ))
    return findings


def check_cost_waste(data: dict) -> list[Finding]:
    findings = []

    for vol in data.get("ebs_volumes", []):
        monthly = float(vol.get("monthly_cost_usd") or 0)
        if not vol.get("attached", True) and vol.get("state") in ("available", "unattached"):
            findings.append(Finding(
                check="unattached_ebs_volume",
                resource=vol.get("id", "vol-unknown"),
                severity="MEDIUM",
                title=f"Unattached EBS volume still billing ({vol.get('size_gb', '?')} GiB)",
                explanation=(
                    "Detached volumes keep charging per GiB-month even though "
                    "nothing is using them, and they may hold forgotten data."
                ),
                remediation=(
                    "Snapshot it if the data might matter, then delete the "
                    "volume. Tag volumes with an owner so orphans are easy to spot."
                ),
                estimated_monthly_waste_usd=round(monthly, 2),
            ))
        elif vol.get("type") == "gp2":
            findings.append(Finding(
                check="gp2_volume",
                resource=vol.get("id", "vol-unknown"),
                severity="LOW",
                title="gp2 volume: gp3 is ~20% cheaper with better baseline performance",
                explanation=(
                    "gp3 costs less per GiB than gp2 and lets you provision "
                    "IOPS/throughput independently."
                ),
                remediation=(
                    "Modify the volume type to gp3 in the EC2 console or via "
                    "`aws ec2 modify-volume` -- it is an online operation with "
                    "no downtime."
                ),
                estimated_monthly_waste_usd=round(monthly * 0.20, 2),
            ))

    for eip in data.get("elastic_ips", []):
        if not eip.get("associated", True):
            findings.append(Finding(
                check="unused_elastic_ip",
                resource=eip.get("id", "eip-unknown"),
                severity="LOW",
                title="Unused Elastic IP address",
                explanation=(
                    "AWS charges for public IPv4 addresses that are allocated "
                    "but not attached to a running resource."
                ),
                remediation="Release the address if nothing needs it, or attach it.",
                estimated_monthly_waste_usd=3.60,  # ~$0.005/hr
            ))

    for snap in data.get("snapshots", []):
        age = snap.get("age_days") or 0
        if age > 180:
            # Rough gp snapshot storage price: $0.05/GiB-month.
            waste = round(float(snap.get("size_gb") or 0) * 0.05, 2)
            findings.append(Finding(
                check="old_snapshot",
                resource=snap.get("id", "snap-unknown"),
                severity="LOW",
                title=f"Snapshot is {age} days old ({snap.get('size_gb', '?')} GiB)",
                explanation=(
                    "Old snapshots accumulate quietly and bill every month; "
                    "most are never restored."
                ),
                remediation=(
                    "Apply a lifecycle policy (Amazon Data Lifecycle Manager) "
                    "to expire snapshots, and delete ones past retention."
                ),
                estimated_monthly_waste_usd=waste,
            ))

    return findings


ALL_CHECKS = [
    check_public_s3,
    check_open_security_groups,
    check_unencrypted_ebs,
    check_root_mfa,
    check_idle_and_oversized,
    check_cost_waste,
]


def run_checks(data: dict) -> list[Finding]:
    findings: list[Finding] = []
    for check in ALL_CHECKS:
        findings.extend(check(data))
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.check, f.resource))
    return findings


# --------------------------------------------------------------------------
# Scoring & reporting
# --------------------------------------------------------------------------


def summarise(findings: list[Finding]) -> dict:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    risk_score = min(100, sum(SEVERITY_WEIGHT[f.severity] for f in findings))
    grade = (
        "A" if risk_score == 0 else
        "B" if risk_score < 15 else
        "C" if risk_score < 35 else
        "D" if risk_score < 60 else
        "F"
    )
    return {
        "total_findings": len(findings),
        "by_severity": counts,
        "risk_score": risk_score,  # 0 (clean) .. 100 (worst)
        "grade": grade,
        "estimated_monthly_waste_usd": round(
            sum(f.estimated_monthly_waste_usd for f in findings), 2),
    }


def build_report(data: dict, findings: list[Finding], mode: str) -> dict:
    return {
        "tool": "aws-security-cost-agent",
        "mode": mode,
        "account_alias": data.get("account", {}).get("alias", "unknown"),
        "region": data.get("region", "unknown"),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": summarise(findings),
        "findings": [f.to_dict() for f in findings],
    }


def render_text(report: dict) -> str:
    s = report["summary"]
    lines = [
        "=" * 72,
        "  AWS SECURITY & COST AGENT",
        f"  Mode: {report['mode']}   Account: {report['account_alias']}   "
        f"Region: {report['region']}",
        f"  Generated: {report['generated_at']}",
        "=" * 72,
        f"  Findings: {s['total_findings']}   "
        f"CRITICAL {s['by_severity']['CRITICAL']} | HIGH {s['by_severity']['HIGH']} | "
        f"MEDIUM {s['by_severity']['MEDIUM']} | LOW {s['by_severity']['LOW']}",
        f"  Risk score: {s['risk_score']}/100  (grade {s['grade']})",
        f"  Estimated avoidable waste: ${s['estimated_monthly_waste_usd']:,.2f}/month "
        f"(${s['estimated_monthly_waste_usd'] * 12:,.2f}/year)",
        "-" * 72,
    ]
    if not report["findings"]:
        lines.append("  No findings. Nice work -- keep it that way.")
    for i, f in enumerate(report["findings"], 1):
        lines += [
            f"  {i}. [{f['severity']}] {f['title']}",
            f"     Resource : {f['resource']}",
            f"     Why      : {f['explanation']}",
            f"     Fix      : {f['remediation']}",
        ]
        if f["estimated_monthly_waste_usd"]:
            lines.append(
                f"     Waste    : ~${f['estimated_monthly_waste_usd']:,.2f}/month")
        lines.append("")
    lines.append("=" * 72)
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Optional local LLM explanation via Ollama (free, runs on your machine)
# --------------------------------------------------------------------------


def explain_with_ollama(report: dict, timeout: float = 30.0) -> str | None:
    """Ask a local Ollama model to explain the report. None if unavailable."""
    host = os.environ.get("OLLAMA_HOST", "http://localhost:11434").rstrip("/")
    model = os.environ.get("OLLAMA_MODEL", "llama3.2")
    prompt = (
        "You are a cloud security engineer. In plain English, for a busy "
        "engineering manager, summarise the top risks below and the order to "
        "fix them in. Be concise; do not invent findings.\n\n"
        + json.dumps(report["summary"])
        + "\n"
        + "\n".join(f"- [{f['severity']}] {f['title']} ({f['resource']})"
                    for f in report["findings"])
    )
    request = urllib.request.Request(
        f"{host}/api/generate",
        data=json.dumps({"model": model, "prompt": prompt, "stream": False}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
        text = (payload.get("response") or "").strip()
        return text or None
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None  # Ollama not running / model missing -> graceful fallback


# --------------------------------------------------------------------------
# Optional real-AWS collection (read-only; boto3 imported lazily)
# --------------------------------------------------------------------------


def collect_from_aws(region: str | None = None) -> dict:
    """Collect the same data shape as sample_data.json using read-only APIs.

    Requires boto3 and AWS credentials with read-only permissions
    (e.g. the AWS managed policy ReadOnlyAccess). Nothing is modified.
    """
    try:
        import boto3  # noqa: F401  (guarded: demo mode must work without it)
    except ImportError as exc:
        raise RuntimeError(
            "boto3 is not installed. Install it with `pip install boto3`, "
            "or run the zero-dependency demo: `python3 agent.py --demo`."
        ) from exc

    session = boto3.session.Session(region_name=region)
    region = session.region_name or "us-east-1"
    s3, ec2, iam = session.client("s3"), session.client("ec2"), session.client("iam")

    buckets = []
    for bucket in s3.list_buckets().get("Buckets", []):
        public = False
        try:
            status = s3.get_bucket_policy_status(Bucket=bucket["Name"])
            public = bool(status["PolicyStatus"]["IsPublic"])
        except Exception:
            pass  # no bucket policy -> not public via policy
        try:
            acl = s3.get_bucket_acl(Bucket=bucket["Name"])
            public = public or any(
                g.get("Grantee", {}).get("URI", "").endswith("AllUsers")
                for g in acl.get("Grants", []))
        except Exception:
            pass
        buckets.append({"name": bucket["Name"], "public": public})

    security_groups = []
    for sg in ec2.describe_security_groups()["SecurityGroups"]:
        ingress = []
        for perm in sg.get("IpPermissions", []):
            cidrs = [r["CidrIp"] for r in perm.get("IpRanges", [])]
            cidrs += [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", [])]
            for cidr in cidrs:
                ingress.append({
                    "cidr": cidr,
                    "from_port": perm.get("FromPort"),
                    "to_port": perm.get("ToPort"),
                    "protocol": perm.get("IpProtocol", "tcp"),
                })
        security_groups.append(
            {"id": sg["GroupId"], "name": sg.get("GroupName", ""), "ingress": ingress})

    volumes = []
    for vol in ec2.describe_volumes()["Volumes"]:
        volumes.append({
            "id": vol["VolumeId"],
            "encrypted": bool(vol.get("Encrypted")),
            "size_gb": vol.get("Size"),
            "type": vol.get("VolumeType"),
            "state": vol.get("State"),
            "attached": bool(vol.get("Attachments")),
            # Rough gp3 list price; exact pricing varies by region/type.
            "monthly_cost_usd": round((vol.get("Size") or 0) * 0.08, 2),
        })

    instances = []
    reservations = ec2.describe_instances()["Reservations"]
    for reservation in reservations:
        for inst in reservation["Instances"]:
            name = next((t["Value"] for t in inst.get("Tags", [])
                         if t["Key"] == "Name"), "")
            instances.append({
                "id": inst["InstanceId"],
                "name": name,
                "type": inst.get("InstanceType"),
                "state": inst["State"]["Name"],
                # CPU metrics need CloudWatch; left unknown so the idle
                # check stays silent rather than guessing (see roadmap).
                "avg_cpu_percent_7d": None,
                "monthly_cost_usd": 0,
            })

    addresses = ec2.describe_addresses().get("Addresses", [])
    elastic_ips = [{
        "id": a.get("AllocationId") or a.get("PublicIp", "unknown"),
        "associated": bool(a.get("AssociationId")),
    } for a in addresses]

    summary = iam.get_account_summary().get("SummaryMap", {})
    account = {
        "alias": "aws-account",
        "root_mfa_enabled": bool(summary.get("AccountMFAEnabled")),
    }

    return {
        "account": account,
        "region": region,
        "s3_buckets": buckets,
        "security_groups": security_groups,
        "ebs_volumes": volumes,
        "ec2_instances": instances,
        "elastic_ips": elastic_ips,
        "snapshots": [],
    }


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def load_sample_data(path: Path | None = None) -> dict:
    path = path or Path(__file__).with_name("sample_data.json")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cost-free AWS security & cost checker (demo needs no AWS account).")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--demo", action="store_true",
                      help="run against fictional sample data (default)")
    mode.add_argument("--aws", action="store_true",
                      help="run against a real AWS account, read-only (needs boto3)")
    mode.add_argument("--data", metavar="FILE",
                      help="run against your own JSON file in the sample_data.json shape")
    parser.add_argument("--region", help="AWS region for --aws (default: your AWS config)")
    parser.add_argument("--json", action="store_true", help="output JSON instead of text")
    parser.add_argument("--fail-on-critical", action="store_true",
                        help="exit 1 if any CRITICAL finding exists (for CI/cron alerting)")
    parser.add_argument("--explain", action="store_true",
                        help="add a plain-English summary from a local Ollama model "
                             "(optional; falls back gracefully if Ollama is not running)")
    args = parser.parse_args(argv)

    try:
        if args.aws:
            data, mode_name = collect_from_aws(args.region), "aws (read-only)"
        elif args.data:
            data, mode_name = load_sample_data(Path(args.data)), f"file:{args.data}"
        else:
            data, mode_name = load_sample_data(), "demo (fictional data)"
    except (RuntimeError, OSError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    report = build_report(data, run_checks(data), mode_name)

    explanation = explain_with_ollama(report) if args.explain else None
    if args.json:
        if args.explain:
            report["ollama_explanation"] = explanation  # null if unavailable
        print(json.dumps(report, indent=2))
    else:
        print(render_text(report))
        if args.explain:
            print("\n--- Local LLM explanation (Ollama) ---")
            print(explanation or (
                "Ollama is not reachable at "
                f"{os.environ.get('OLLAMA_HOST', 'http://localhost:11434')} -- "
                "skipping the AI summary. The findings above already include "
                "plain-English explanations. To enable: install Ollama, run "
                "`ollama pull llama3.2`, then re-run with --explain."))
    if args.fail_on_critical and report["summary"]["by_severity"]["CRITICAL"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
