# VPC Flow Log Analysis Report

## Lab

**Lab M8.04 - Enable Flow Logs + Interpret Traffic Patterns**

## Environment Summary

The lab environment was deployed in **AWS Region `us-east-1`** and consisted of a public EC2 instance inside a dedicated VPC.

| Resource | Value |
|---|---|
| VPC | `vpc-0a0039516d190a381` |
| Availability Zone | `us-east-1a` |
| Subnet | `subnet-084525a5dfb74106e` |
| Security Group | `sg-08b80ee65e723981a` |
| EC2 Instance | `i-08a57dc7667d5f520` |
| Public IP | `3.237.96.14` |
| Flow Log Group | `/aws/vpc/m8-lab4-flowlogs` |
| Flow Log Traffic Type | `ALL` |
| SNS Topic | `m8-lab4-security-alerts` |

The security group allowed inbound HTTP traffic on TCP port `80` from `0.0.0.0/0`, while SSH port `22` had no inbound rule. This intentional configuration produced both `ACCEPT` and `REJECT` records for analysis.

---

## Traffic Generation

### Accepted Traffic

HTTP requests were generated against the public EC2 instance:

```bash
for i in 1 2 3; do
  curl -s -o /dev/null -w "HTTP %{http_code}\n" "http://$PUBLIC_IP/"
done
```

Observed result:

```text
HTTP 200
HTTP 200
HTTP 200
```

This confirmed that TCP port `80` was reachable and generated `ACCEPT` records in the VPC Flow Logs.

### Rejected SSH Traffic

Repeated SSH connection attempts were generated against TCP port `22`:

```bash
for i in $(seq 1 110); do
  nc -z -w1 "$PUBLIC_IP" 22 2>/dev/null || true

  if [ $((i % 20)) -eq 0 ]; then
    echo "$i/110 attempts sent"
  fi
done
```

Because TCP port `22` was not allowed by the security group, these connection attempts were rejected and recorded as `REJECT`.

### Multi-Port Probe

A multi-port probe was generated against more than 20 ports:

```bash
for port in \
  21 23 25 110 143 443 445 465 587 993 995 \
  1433 1521 2049 3306 3389 5432 5900 5985 \
  6379 8080 8443 9200 9300 27017
do
  nc -z -w1 "$PUBLIC_IP" "$port" 2>/dev/null || true
done
```

This created a controlled port-scan pattern for CloudWatch Logs Insights to detect.

---

# Traffic Summary

The screenshots were captured from CloudWatch Logs Insights over approximately a one-hour analysis window.

Observed evidence from the queries:

- `ACCEPT` traffic was present and HTTP requests returned `200`.
- Query 1 matched accepted traffic and returned the top 10 destination IP addresses.
- Query 2 matched **148 rejected SSH log records** and grouped them across multiple source IP addresses.
- Query 3 matched rejected traffic and identified **one source** that exceeded the threshold of 20 unique rejected destination ports.

The exact total connection count was not calculated in the submitted screenshots, so no unsupported total is stated here.

A suitable query to calculate exact totals would be:

```sql
stats
  count(*) as totalConnections,
  sum(action="ACCEPT") as accepted,
  sum(action="REJECT") as rejected
```

If CloudWatch Logs Insights does not accept boolean expressions inside `sum()`, use separate queries:

```sql
filter action = "ACCEPT"
| stats count(*) as acceptedConnections
```

```sql
filter action = "REJECT"
| stats count(*) as rejectedConnections
```

---

# Query 1 - Top 10 Destination IPs

## CloudWatch Logs Insights Query

```sql
filter action = "ACCEPT"
| stats sum(bytes) as totalBytes by dstAddr
| sort totalBytes desc
| limit 10
```

## Observed Results

The top destination addresses visible in the query result were:

1. `10.30.1.93`
2. `141.7.125.227`
3. `13.220.36.112`
4. `100.55.129.238`
5. `20.65.194.129`
6. `93.174.93.12`
7. `52.207.222.50`
8. `54.197.201.248`
9. `3.94.91.31`
10. `54.81.127.33`

The private address:

```text
10.30.1.93
```

was the largest destination by accepted byte volume in the displayed result.

## Interpretation

This query helps identify:

- high-volume destinations
- unexpected outbound communication
- destinations receiving the most accepted traffic
- possible unusual data-transfer patterns

The presence of the private VPC address as the dominant destination is consistent with traffic involving the EC2 network interface inside the VPC.

---

# Query 2 - Rejected SSH Attempts

## CloudWatch Logs Insights Query

```sql
fields @timestamp, srcAddr, dstPort
| filter dstPort = 22 and action = "REJECT"
| stats count() as attempts by srcAddr
| sort attempts desc
```

## Observed Results

The query matched **148 rejected SSH records** in the selected time window.

The dominant source shown in the visualization was:

```text
141.7.125.227
```

Other source IP addresses visible in the result included:

```text
76.114.147.153
196.189.185.59
51.75.200.186
217.199.148.239
149.107.253.189
62.60.130.148
182.8.161.252
178.20.210.151
192.248.150.180
```

## Security Finding 1 - Repeated Rejected SSH Attempts

**Finding:** Repeated SSH connection attempts were observed against TCP port `22`.

**Primary observed source:** `141.7.125.227`

**Action:** `REJECT`

**Reason:** The security group intentionally had no inbound SSH rule.

**Security relevance:** High if unexpected in a production environment.

Repeated SSH attempts can indicate:

- brute-force authentication attempts
- automated vulnerability scanning
- reconnaissance
- bot activity
- credential attacks

In this lab, a large portion of the SSH activity was intentionally generated to validate the detection pipeline. Therefore, the observed event is classified as a **controlled simulated security event**, not evidence that the EC2 instance was compromised.

---

# Query 3 - Port Scanning Detection

## CloudWatch Logs Insights Query

```sql
fields @timestamp, srcAddr, dstPort
| filter action = "REJECT"
| stats count_distinct(dstPort) as uniquePorts by srcAddr
| filter uniquePorts > 20
| sort uniquePorts desc
```

## Observed Results

The query identified one source that crossed the configured threshold:

```text
141.7.125.227
```

The query required more than 20 unique rejected destination ports, and the controlled probe tested 25 ports.

## Security Finding 2 - Port Scan Pattern

**Finding:** A source attempted connections to more than 20 different rejected destination ports.

**Source:** `141.7.125.227`

**Detection threshold:** `uniquePorts > 20`

**Observed behavior:** Multi-port probing

**Classification:** Simulated port-scan activity generated intentionally for this lab

**Security relevance:** High if the source is unknown or unauthorized.

A multi-port scan is commonly associated with reconnaissance. Attackers use scanning to identify exposed services before attempting exploitation.

In production, this event should trigger:

1. validation of whether the source is authorized
2. correlation with application, firewall, WAF, and GuardDuty findings
3. possible blocking at the security group, NACL, firewall, or edge layer
4. additional monitoring for follow-on exploitation attempts

---

# CloudWatch Alarm

A custom metric filter converted rejected SSH Flow Log entries into the metric:

```text
Namespace:  CustomMetrics
MetricName: RejectedSSHAttempts
```

The metric filter used:

```bash
aws logs put-metric-filter \
  --log-group-name "$LOG_GROUP" \
  --filter-name RejectedSSHAttempts \
  --filter-pattern '[version, account, eni, source, destination, srcport, destport="22", protocol="6", packets, bytes, windowstart, windowend, action="REJECT", flowlogstatus]' \
  --metric-transformations \
  metricName=RejectedSSHAttempts,metricNamespace=CustomMetrics,metricValue=1,defaultValue=0
```

The CloudWatch alarm was created with:

```bash
aws cloudwatch put-metric-alarm \
  --alarm-name rejected-ssh-attempts \
  --metric-name RejectedSSHAttempts \
  --namespace CustomMetrics \
  --statistic Sum \
  --period 300 \
  --evaluation-periods 1 \
  --threshold 100 \
  --comparison-operator GreaterThanThreshold \
  --alarm-actions "$SNS_TOPIC_ARN"
```

## Alarm Configuration

| Setting | Value |
|---|---|
| Alarm name | `rejected-ssh-attempts` |
| Namespace | `CustomMetrics` |
| Metric | `RejectedSSHAttempts` |
| Statistic | `Sum` |
| Period | `300 seconds` |
| Evaluation periods | `1` |
| Threshold | `100` |
| Comparison operator | `GreaterThanThreshold` |
| Alarm action | SNS topic `m8-lab4-security-alerts` |

The alarm checks whether rejected SSH attempts exceed `100` during a five-minute evaluation window.

Because the comparison operator is:

```text
GreaterThanThreshold
```

the metric must reach at least:

```text
101
```

within the evaluation period to enter the `ALARM` state.

An earlier verification returned:

```text
INSUFFICIENT_DATA
```

This indicates that the alarm existed but did not yet have enough recent metric data in its active evaluation window.

To trigger the alarm intentionally, the 110-attempt SSH test should be run again after the alarm is active, followed by a short wait for Flow Log delivery, metric-filter processing, and alarm evaluation.

Verification command:

```bash
aws cloudwatch describe-alarms \
  --alarm-names rejected-ssh-attempts \
  --query 'MetricAlarms[0].StateValue' \
  --output text
```

---

# Security Findings Summary

## Finding 1 - Rejected SSH Activity

- **Source:** Primarily `141.7.125.227` in the captured test
- **Destination port:** `22`
- **Action:** `REJECT`
- **Observed records:** 148 matching rejected SSH records in the query window
- **Risk:** High if unexpected
- **Lab classification:** Controlled test traffic

## Finding 2 - Port Scan Pattern

- **Source:** `141.7.125.227`
- **Unique destination ports:** Greater than 20
- **Action:** `REJECT`
- **Risk:** High if unexpected
- **Lab classification:** Controlled multi-port probe

## Finding 3 - Unsolicited Internet Traffic

The query results contained multiple public source IP addresses attempting SSH.

This demonstrates that public cloud resources can receive unsolicited connection attempts even when the targeted service is not exposed.

The security group prevented successful SSH access.

---

# Recommendations

## 1. Keep SSH Closed to the Public Internet

Do not expose TCP port `22` to:

```text
0.0.0.0/0
```

If SSH is required, restrict it to trusted source CIDRs or use **AWS Systems Manager Session Manager** instead.

## 2. Enable Amazon GuardDuty

GuardDuty can analyze network and account telemetry to identify patterns such as:

- reconnaissance
- port scanning
- brute-force behavior
- unusual network connections
- compromised-resource activity

## 3. Maintain VPC Flow Logs

Keep Flow Logs enabled for security-relevant VPCs and centralize them where possible.

Production retention should generally be longer than the seven-day lab setting.

## 4. Alert on Excessive Rejected Connections

The `RejectedSSHAttempts` metric and CloudWatch alarm provide a basic detection mechanism.

Similar filters can be created for:

- repeated RDP attempts on port `3389`
- rejected database connections
- repeated access to sensitive administrative ports
- abnormal connection volumes

## 5. Apply Least-Privilege Security Group Rules

Only expose ports required by the workload.

Avoid broad inbound rules unless operationally justified.

## 6. Correlate Before Blocking

Rejected traffic alone does not prove compromise.

Before blocking an address, correlate:

- VPC Flow Logs
- CloudWatch application logs
- GuardDuty findings
- WAF logs
- ALB access logs
- authentication logs
- known internal security testing

## 7. Consider Automated Response

For production environments, repeated malicious behavior can be integrated with:

- EventBridge
- Lambda
- AWS Network Firewall
- AWS WAF
- Security Hub
- SIEM/SOAR platforms

to automate investigation or containment.

---

# Conclusion

The lab successfully demonstrated how VPC Flow Logs can be used to observe actual network connection attempts rather than relying only on security group configuration.

The environment generated both:

```text
ACCEPT
```

and:

```text
REJECT
```

traffic.

CloudWatch Logs Insights was then used to:

1. identify the top destination IP addresses by accepted traffic volume
2. identify rejected SSH attempts
3. detect a simulated multi-port scanning pattern

The strongest observed security signal was the source:

```text
141.7.125.227
```

which appeared in both the rejected SSH analysis and the port-scanning detection query. In this lab, the activity was intentionally generated for testing, but the same pattern from an unknown source in production would warrant investigation.

The custom CloudWatch metric and alarm completed the monitoring pipeline:

```text
VPC Traffic
    |
    v
VPC Flow Logs
    |
    v
CloudWatch Logs
    |
    +----------------------+
    |                      |
    v                      v
Logs Insights        Metric Filter
    |                      |
    v                      v
Traffic Analysis     RejectedSSHAttempts
                           |
                           v
                    CloudWatch Alarm
                           |
                           v
                      SNS Notification
```

This provides a practical foundation for network monitoring, threat detection, and alerting in AWS.
