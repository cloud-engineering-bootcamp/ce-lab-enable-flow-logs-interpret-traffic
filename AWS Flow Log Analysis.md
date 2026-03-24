# AWS Flow Log Analysis 
**Date:** 2026-03-24
**Region:** us-east-1
**Account Owner:** rizwan

---

## Executive Summary

VPC Flow Logs are **not capturing any traffic data** despite infrastructure being partially set up today. Several critical security and operational gaps were identified across the account's network, logging, and automation layers.

---

## 1. VPC Flow Logs — Current Status

| Item | Status |
|------|--------|
| Flow Logs configured on VPC | **NO** |
| CloudWatch log group `/aws/vpc/flowlogs` | Exists, 7-day retention, **0 bytes stored** |
| IAM Role `flowlogsRole` | Created 2026-03-24, **never used** |
| Traffic data available | **None** |

### Finding: Flow Logs Not Enabled on VPC

`aws ec2 describe-flow-logs` returns an empty array. Although the supporting infrastructure (`flowlogsRole` with `VPCFlowLogsPolicy`, the `/aws/vpc/flowlogs` CloudWatch log group) was created today, the flow log was never attached to VPC `vpc-0b1948e6cda587154`.

**Impact:** No network traffic visibility. Cannot detect port scanning, unusual outbound connections, lateral movement, or rejected traffic.

**Fix:**
```bash
aws ec2 create-flow-log \
  --resource-type VPC \
  --resource-ids vpc-0b1948e6cda587154 \
  --traffic-type ALL \
  --log-destination-type cloud-watch-logs \
  --log-group-name /aws/vpc/flowlogs \
  --deliver-logs-permission-arn arn:aws:iam::677746514416:role/flowlogsRole
```

---

## 2. Network Architecture

### VPC: `vpc-0b1948e6cda587154`
- **CIDR:** 172.31.0.0/16 (default VPC)
- **Internet Gateway:** `igw-0a8c8ce9f42ab1ac4` — attached, active
- **NAT Gateway:** None
- **Private Subnets:** None

### Subnets (all public, all auto-assign public IPs)

| Subnet ID | CIDR | AZ |
|-----------|------|----|
| subnet-0f2ec0bce44270f59 | 172.31.0.0/20 | us-east-1a |
| subnet-03bd18ea188a74a6e | 172.31.16.0/20 | us-east-1c |
| subnet-0afa4ef89a0011ae1 | 172.31.32.0/20 | us-east-1d |
| subnet-03be1636425f6a6bf | 172.31.48.0/20 | us-east-1e |
| subnet-01272f1a33992258c | 172.31.64.0/20 | us-east-1f |
| subnet-01aa7dfb36a37e04f | 172.31.80.0/20 | us-east-1b |

**Finding:** All workloads run in public subnets with direct internet exposure. There are no private subnets or NAT Gateway to isolate backend services.

---

## 3. Security Group Analysis — HIGH RISK

Six security groups exist in the default VPC. **All five launch-wizard groups expose SSH to the entire internet.**

### `sg-041dc22bc28344e77` — launch-wizard-4 (CRITICAL)
| Direction | Protocol | Port | Source |
|-----------|----------|------|--------|
| Inbound | TCP | 22 (SSH) | 0.0.0.0/0 |
| Inbound | TCP | 80 (HTTP) | 0.0.0.0/0 |
| Inbound | TCP | 443 (HTTPS) | 0.0.0.0/0 |
| Inbound | TCP | **5000 (Flask dev)** | 0.0.0.0/0 |
| Outbound | All | All | 0.0.0.0/0 |

> **Critical:** Port 5000 is the Flask development server and is explicitly exposed to the internet. Application logs confirm this is a production workload (`server.py` via Werkzeug). Flask's dev server is single-threaded, unencrypted, and unsupported for production use.

### `sg-03d122c0ae7b2e214` — launch-wizard-1
### `sg-024fbe844ee7f311e` — launch-wizard-2
### `sg-0780be4b49b3b3efe` — launch-wizard-3
### `sg-059b9b726d2bf7c86` — launch-wizard-5
All share the same pattern: SSH (22), HTTP (80), HTTPS (443) open to `0.0.0.0/0`.

### `sg-0388664756b396b56` — default
Inbound allows all traffic from within the same security group. Outbound unrestricted.

**Key Risk:** SSH open to 0.0.0.0/0 across all groups means any internet host can attempt brute-force or credential attacks on any running instance. With no flow logs capturing REJECT records, there is no visibility into how frequently this is being probed.

---

## 4. Network ACL

| Rule | Direction | Action | Protocol | CIDR |
|------|-----------|--------|----------|------|
| 100 | Inbound | ALLOW | All | 0.0.0.0/0 |
| 32767 | Inbound | DENY | All | 0.0.0.0/0 |
| 100 | Outbound | ALLOW | All | 0.0.0.0/0 |
| 32767 | Outbound | DENY | All | 0.0.0.0/0 |

Default NACL — all traffic allowed. Provides no additional network-layer filtering beyond security groups.

---

## 5. CloudTrail — NOT CONFIGURED

`aws cloudtrail describe-trails` returns an empty list. There is **no audit trail** of API calls, console logins, resource changes, or IAM activity in this account.

**Impact:** Cannot investigate incidents, detect credential misuse, or meet compliance requirements (SOC 2, PCI-DSS, CIS Benchmark).

**Fix:** Enable CloudTrail with an S3 destination and CloudWatch Logs integration.

---

## 6. CloudWatch Logs — Log Groups

| Log Group | Retention | Stored Data | Status |
|-----------|-----------|-------------|--------|
| `/aws/vpc/flowlogs` | 7 days | 0 bytes | No flow log attached |
| `/aws/application/api` | 30 days | ~1.1 MB | Data present (from terminated instance) |
| `/aws/lambda/daily-cost-report` | None | 7 KB | Errors only |
| `/aws/lambda/finops-weekly-digest` | None | 3 KB | Errors only |
| `/aws/lambda/idle-resource-checker` | None | 3 KB | Errors only |
| `/ec2/test-iam-role` | None | 138 bytes | Minimal |
| `RDSOSMetrics` | 30 days | 8.6 KB | Present (no active RDS) |

---

## 7. Application Logs — `/aws/application/api`

Instance `i-06c37f7d08d0c85a2` (terminated, last seen 2026-03-09) generated logs showing:

- Flask app started on `172.31.75.164:5000` (us-east-1b subnet, public IP)
- Development server warning: *"Do not use it in a production deployment"*
- High-frequency burst of requests to `/` — 30+ GET requests in under 1 second from `127.0.0.1` (load test or health check loop)
- One `POST /order` recorded: `order_id: ord-97e8cb2b`, `amount: $99.99`, `user_id: user-123`

**Observation:** Traffic was all localhost (`127.0.0.1`). No external IP traffic was logged — consistent with no flow logs being captured.

---

## 8. Lambda FinOps Functions — All Failing

All three Lambda functions are in a broken state. Every invocation since deployment fails with the same error:

```
[ERROR] NotFoundException: An error occurred (NotFound) when calling
the Publish operation: Topic does not exist
```

| Function | Schedule | Last Error | Retries Seen |
|----------|----------|------------|--------------|
| `daily-cost-report` | 8:00 AM UTC daily | 2026-03-24 | 3 per run |
| `idle-resource-checker` | 9:00 AM Mon | 2026-03-23 | 3 per run |
| `finops-weekly-digest` | 10:00 AM Mon | — | — |

**Existing SNS topics:**
- `CloudWatchAlerts`
- `billing-alerts`
- `budget-alerts`
- `cost-anomaly-alerts`

The Lambda code references an SNS topic ARN that does not exist in the account. Each Lambda retries 3 times before failing, wasting Lambda execution time and generating noise.

**Impact:** No FinOps cost reports, no idle resource alerts, no weekly digest are being delivered. The system silently fails every day.

---

## 9. CloudWatch Alarms

| Alarm | State | Metric | Threshold |
|-------|-------|--------|-----------|
| `OrderAPI-OrderRate-Drop` | **ALARM** | OrdersPerMinute < 1 | 1.0 |
| `HighErrorRate` | INSUFFICIENT_DATA | ErrorCount | 10 |
| `HighMemoryUtilization` | INSUFFICIENT_DATA | MemoryUtilization | 85% |
| `LowDiskSpace` | INSUFFICIENT_DATA | disk_used_percent | 80% |
| `high-cpu-alarm` | INSUFFICIENT_DATA | CPUUtilization | 80% |
| `Billing-Alert-$10` | OK | EstimatedCharges | $10 |
| `HighCPUUtilization` | OK | CPUUtilization | 80% |
| `OrderAPI-CPU-Critical` | OK | cpu_usage_user | 80% |
| `OrderAPI-ErrorRate-Critical` | OK | ErrorRate | 5% |
| `OrderAPI-ErrorRate-Warning` | OK | ErrorRate | 1% |
| `OrderAPI-Latency-P95-Critical` | OK | P95LatencyMs | 1000ms |
| `OrderAPI-Latency-P95-Warning` | OK | P95LatencyMs | 500ms |
| `OrderAPI-Memory-Critical` | OK | mem_used_percent | 90% |

**Active Alarm:** `OrderAPI-OrderRate-Drop` — the Order API has zero traffic (application instance is terminated). This alarm has been firing but connected SNS topic `CloudWatchAlerts` exists, so notifications should route correctly.

**INSUFFICIENT_DATA alarms** (HighErrorRate, HighMemoryUtilization, LowDiskSpace, high-cpu-alarm) indicate no EC2 instances are currently publishing metrics via CloudWatch Agent — consistent with no running instances.

---

## 10. Orphaned IAM Roles (Security Hygiene)

| Role | Created | Last Used | Risk |
|------|---------|-----------|------|
| `flowlogsRole` | 2026-03-24 | Never | Low — unused |
| `launch-wizard-*` security groups | Various | — | 5 overly permissive groups persist after instances terminated |

Multiple `launch-wizard` security groups remain from terminated instances. These accumulate over time and expand the attack surface if new instances are launched with them by default.

---

## 11. S3 Buckets

| Bucket | Created |
|--------|---------|
| `deploy-lab-677746514416-blue` | 2026-03-24 |
| `deploy-lab-677746514416-green` | 2026-03-24 |

Both buckets were created today, likely for a blue/green deployment lab exercise. No bucket policy or public access configuration was assessed.

---

## Summary of Findings

| # | Finding | Severity | Status |
|---|---------|----------|--------|
| 1 | VPC Flow Logs not enabled — zero network visibility | High | Not remediated |
| 2 | No CloudTrail — no API audit logging | High | Not remediated |
| 3 | SSH (port 22) open to 0.0.0.0/0 on all 5 security groups | High | Not remediated |
| 4 | Flask dev server (port 5000) exposed to internet | High | Not remediated |
| 5 | All subnets public — no network segmentation | Medium | Architectural gap |
| 6 | All FinOps Lambda functions failing — SNS topic missing | Medium | Broken |
| 7 | `OrderAPI-OrderRate-Drop` alarm in ALARM state | Medium | Application down |
| 8 | Lambda log groups have no retention policy set | Low | Not remediated |
| 9 | 5 orphaned launch-wizard security groups | Low | Cleanup needed |
| 10 | Default NACL — no additional network filtering | Low | Default config |

---

## Recommended Next Steps

1. **Immediately** — Enable VPC flow logs on `vpc-0b1948e6cda587154` (role and log group are ready).
2. **Immediately** — Enable CloudTrail with multi-region coverage and S3 delivery.
3. **Short-term** — Restrict SSH (port 22) to known IP ranges; remove public exposure.
4. **Short-term** — Fix Lambda SNS topic ARN references or create the missing topic.
5. **Short-term** — Replace Flask dev server with a production WSGI server (gunicorn/uvicorn) behind port 443.
6. **Medium-term** — Create private subnets and move application tier behind a NAT Gateway.
7. **Cleanup** — Delete unused launch-wizard security groups and set retention policies on Lambda log groups.
