# AWS Security & Cost Agent

A **cost-free, read-only** Python agent that checks an AWS account for common
security misconfigurations and cost waste — and explains every finding in
plain English, with concrete remediation steps.

It runs in three modes:

| Mode | Command | Needs |
| --- | --- | --- |
| **Demo** | `python3 agent.py --demo` | Nothing — Python 3.10+ standard library only, fictional data |
| **Real AWS** | `python3 agent.py --aws` | `boto3` + read-only AWS credentials |
| **Local AI summary** | add `--explain` | Optional [Ollama](https://ollama.com) running locally (free) |

No paid services, no API keys, no data leaves your machine.

## Why

Tools like AWS Security Hub, Trusted Advisor (full checks) and third-party
CSPMs are excellent — and mostly paid. This project covers the
highest-impact basics for free, in a single dependency-free file you can
read end to end, run in CI, or schedule with cron. It's also a learning
project: every check is a small, tested function.

## Features

**Security checks**

- 🌐 **Public S3 buckets** — buckets readable by anyone on the internet *(CRITICAL)*
- 🔓 **Open security groups** — `0.0.0.0/0` / `::/0` ingress, with sensitive
  ports (SSH 22, RDP 3389, MySQL 3306, PostgreSQL 5432, Redis 6379,
  MongoDB 27017, Elasticsearch 9200) and all-traffic rules rated CRITICAL;
  public 80/443 noted as LOW so intentional web exposure isn't noise
- 🔐 **Unencrypted EBS volumes** *(HIGH)*
- 👑 **Root account MFA disabled** *(CRITICAL)*

**Cost checks** (each with an estimated $/month waste figure)

- 💤 **Idle EC2 instances** — running, <5% average CPU over 7 days
- 📉 **Oversized EC2 instances** — <15% average CPU, likely one size too big
- 💾 **Unattached EBS volumes** still billing
- 🔄 **gp2 volumes** — gp3 is ~20% cheaper with better baseline performance
- 📍 **Unused Elastic IPs**
- 🗄️ **Snapshots older than 180 days**

**Reporting**

- Severity scoring (CRITICAL / HIGH / MEDIUM / LOW), an overall risk score
  (0–100) with a letter grade, and total estimated avoidable waste per
  month/year
- Plain-English *why it matters* + *how to fix it* for every finding
- Text report by default, `--json` for machine-readable output
- `--fail-on-critical` exits non-zero for CI/cron alerting
- `--data your.json` runs the checks against your own data in the
  `sample_data.json` shape
- Optional `--explain`: a local Ollama LLM summarises the top risks and fix
  order. If Ollama isn't running, the agent says so and carries on — it
  never fails because of the optional AI layer

## Architecture

```text
                    ┌─────────────────────┐
  sample_data.json ─┤                     │
  (demo, fictional) │                     │      ┌──────────────────┐
                    │   data dict         ├─────▶│  checks          │
  AWS APIs (boto3,  │   (one shared       │      │  6 small, pure,  │
  read-only) ───────┤    shape)           │      │  unit-tested     │
                    │                     │      │  functions       │
  your.json ────────┤                     │      └────────┬─────────┘
                    └─────────────────────┘               │ findings
                                                          ▼
                              ┌───────────────────────────────────────┐
                              │ scoring → text / JSON report          │
                              │ optional: Ollama (localhost:11434)    │
                              │           plain-English summary       │
                              └───────────────────────────────────────┘
```

The key design choice: **collection is separated from checking**. Demo JSON,
a hand-written file, and live boto3 calls all produce the same plain dict,
and the checks are pure functions over that dict — which is why they're
trivially unit-testable without an AWS account, and why demo mode needs
zero dependencies (boto3 is imported lazily, only inside `--aws` mode).

```text
aws-security-cost-agent/
├── agent.py                  # CLI, checks, scoring, reporting, Ollama + AWS modes
├── sample_data.json          # fictional demo data (triggers every check)
├── tests/
│   └── test_agent.py         # 30 stdlib unittest tests
├── requirements.txt          # boto3 only, and only for --aws mode
└── .github/workflows/ci.yml  # tests + demo smoke test, Python 3.10–3.12
```

## Quickstart (demo — no AWS account, no installs)

```bash
git clone https://github.com/sivasiva1997/aws-security-cost-agent.git
cd aws-security-cost-agent
python3 agent.py --demo
```

### Sample output (real run against the bundled fictional data)

```text
========================================================================
  AWS SECURITY & COST AGENT
  Mode: demo (fictional data)   Account: demo-account   Region: ap-south-1
========================================================================
  Findings: 12   CRITICAL 4 | HIGH 1 | MEDIUM 2 | LOW 5
  Risk score: 100/100  (grade F)
  Estimated avoidable waste: $456.60/month ($5,479.20/year)
------------------------------------------------------------------------
  1. [CRITICAL] Sensitive port open to the internet: SSH (22)
     Resource : sg-demo0001 (demo-web-servers)
     Why      : Admin/database ports open to 0.0.0.0/0 are scanned constantly and brute-forced within minutes. Rule: 0.0.0.0/0 -> tcp 22-22.
     Fix      : Restrict the source CIDR to your office/VPN range, or remove the rule entirely and use AWS Systems Manager Session Manager (for SSH/RDP) or a bastion/VPN. Put databases in private subnets with security-group-to-security-group rules.

  ... (findings 2-5 omitted) ...

  6. [MEDIUM] Idle EC2 instance (avg CPU 2.1% over 7 days)
     Resource : i-demo0001 (demo-forgotten-batch-box, m5.2xlarge)
     Why      : This instance is running -- and billing -- around the clock while doing almost no work.
     Fix      : Confirm with the owner, snapshot any needed data, then stop or terminate it. For occasional jobs, schedule start/stop or move the workload to Lambda/Fargate.
     Waste    : ~$280.00/month

  ... (findings 7-12 omitted) ...
========================================================================
```

JSON for scripts/dashboards:

```bash
python3 agent.py --demo --json > report.json
```

## Real AWS mode (read-only)

```bash
pip install boto3
aws configure          # or use SSO / environment variables / an IAM role
python3 agent.py --aws --region ap-south-1
```

- Uses **read-only APIs only** (`ListBuckets`, `DescribeSecurityGroups`,
  `DescribeVolumes`, `DescribeInstances`, `DescribeAddresses`,
  `GetAccountSummary`, …). Nothing is created, modified, or deleted.
- Recommended: attach the AWS managed policy **`ReadOnlyAccess`** to the
  user/role you run it with — least privilege by construction.
- If `boto3` isn't installed, `--aws` prints install guidance and exits
  cleanly; `--demo` keeps working.
- Note: EC2 CPU utilisation isn't collected yet (needs CloudWatch), so the
  idle/oversized checks stay silent in live mode rather than guessing —
  see the roadmap.

> ⚠️ A report from `--aws` mode contains real resource names/IDs. The
> bundled `.gitignore` already excludes `report.json` / `*-report.json` —
> don't commit or share live reports publicly.

## Local AI explanations (Ollama, optional & free)

```bash
# Install Ollama from https://ollama.com, then:
ollama pull llama3.2
python3 agent.py --demo --explain
```

The agent sends only the findings summary to `http://localhost:11434`
(override with `OLLAMA_HOST`; pick a model with `OLLAMA_MODEL`). Everything
stays on your machine. If Ollama isn't running, you get the full report
plus a one-line note — the AI layer is an enhancement, never a dependency.

## Tests

Stdlib `unittest` only — no pytest, no AWS account, runs in milliseconds:

```bash
python3 -m unittest discover -v
# Ran 30 tests ... OK
```

Coverage includes every check (positive and negative cases), severity
scoring/grading, CLI text + JSON modes, `--fail-on-critical` exit codes,
the Ollama-unavailable fallback, and `--aws` without boto3. GitHub Actions
runs the suite plus a demo smoke test on Python 3.10–3.12 for every push
and pull request.

## Roadmap

- [ ] CloudWatch CPU/memory collection so idle/oversized checks work live
- [ ] More checks: IAM users without MFA, unused access keys (>90 days),
      public RDS instances, unencrypted RDS/S3, S3 versioning & lifecycle,
      CloudTrail disabled, VPC flow logs off
- [ ] Multi-region and multi-account (AWS Organizations) scans
- [ ] Cost Explorer integration for actual (not estimated) waste figures
- [ ] HTML report + trend history (SQLite) to track score over time
- [ ] Slack/email alerting on new CRITICAL findings (scheduled via cron/EventBridge)
- [ ] Terraform module to deploy as a scheduled Lambda (still ~free at this scale)

## Author

**J Siva Jegathesan** — Senior AWS DevOps Engineer / Cloud Security Engineer, Chennai, India

- Portfolio: https://sivasiva1997.github.io
- LinkedIn: https://www.linkedin.com/in/siva-j
- GitHub: https://github.com/sivasiva1997

## License

MIT — use it, fork it, learn from it.
