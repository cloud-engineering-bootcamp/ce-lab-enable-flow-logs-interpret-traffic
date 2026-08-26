# Lab M8.04 - Enable Flow Logs + Interpret Traffic Patterns

## Overview

This lab demonstrates how to use **Amazon VPC Flow Logs** and **Amazon CloudWatch Logs Insights** to monitor network traffic, distinguish accepted from rejected connections, detect suspicious connection patterns, and create a CloudWatch alarm for excessive rejected SSH attempts.

The environment was intentionally configured with:

- HTTP port **80** open to the internet
- SSH port **22** not allowed by the security group
- VPC Flow Logs configured for **ALL** traffic
- CloudWatch Logs used as the Flow Log destination
- A metric filter for rejected SSH attempts
- An SNS topic used as the CloudWatch alarm action

---

## Step 0 - Build the Environment

The lab environment was created in **us-east-1**.

The main resources used during the lab were:

| Resource | Value |
|---|---|
| AWS Region | `us-east-1` |
| VPC | `vpc-0a0039516d190a381` |
| Availability Zone | `us-east-1a` |
| Subnet | `subnet-084525a5dfb74106e` |
| Security Group | `sg-08b80ee65e723981a` |
| EC2 Instance | `i-08a57dc7667d5f520` |
| Public IP | `3.237.96.14` |
| CloudWatch Log Group | `/aws/vpc/m8-lab4-flowlogs` |
| SNS Topic | `m8-lab4-security-alerts` |

The EC2 security group was created with HTTP open and SSH intentionally closed:

```bash
aws ec2 authorize-security-group-ingress \
  --group-id "$SG_ID" \
  --protocol tcp \
  --port 80 \
  --cidr 0.0.0.0/0
```

There was no inbound rule for TCP port 22. This was intentional so that SSH attempts would be recorded as `REJECT` in the VPC Flow Logs.

The EC2 instance was configured to run Apache HTTP Server and return:

```html
<h1>M8 Lab 4 - flow log target</h1>
```

### Evidence

![Environment variables and resources](screenshots/00-build-the-environment.png)

---

## Step 1 - Enable VPC Flow Logs

An IAM role was created so that the VPC Flow Logs service could deliver records to CloudWatch Logs.

```bash
aws iam create-role \
  --role-name m8-lab4-flowlogs-role \
  --assume-role-policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": {
        "Service": "vpc-flow-logs.amazonaws.com"
      },
      "Action": "sts:AssumeRole"
    }]
  }'
```

An inline policy was then attached to allow CloudWatch Logs delivery:

```bash
aws iam put-role-policy \
  --role-name m8-lab4-flowlogs-role \
  --policy-name FlowLogsDelivery \
  --policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": [
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams"
      ],
      "Resource": "*"
    }]
  }'
```

The log group was created with a seven-day retention period:

```bash
export LOG_GROUP=/aws/vpc/m8-lab4-flowlogs

aws logs create-log-group \
  --log-group-name "$LOG_GROUP"

aws logs put-retention-policy \
  --log-group-name "$LOG_GROUP" \
  --retention-in-days 7
```

The VPC Flow Log was then created for all traffic:

```bash
aws ec2 create-flow-logs \
  --resource-type VPC \
  --resource-ids "$VPC_ID" \
  --traffic-type ALL \
  --log-destination-type cloud-watch-logs \
  --log-group-name "$LOG_GROUP" \
  --deliver-logs-permission-arn "$ROLE_ARN" \
  --max-aggregation-interval 60
```

Verification showed that the Flow Log was active and delivering successfully:

```text
FlowLogId:         fl-056b081cf9e219868
FlowLogStatus:     ACTIVE
TrafficType:       ALL
LogGroupName:      /aws/vpc/m8-lab4-flowlogs
DeliverLogsStatus: SUCCESS
```

---

## Step 2 - Create the SSH Rejection Metric Filter

A CloudWatch Logs metric filter was created to convert rejected TCP port 22 records into a custom CloudWatch metric.

```bash
aws logs put-metric-filter \
  --log-group-name "$LOG_GROUP" \
  --filter-name RejectedSSHAttempts \
  --filter-pattern '[version, account, eni, source, destination, srcport, destport="22", protocol="6", packets, bytes, windowstart, windowend, action="REJECT", flowlogstatus]' \
  --metric-transformations \
  metricName=RejectedSSHAttempts,metricNamespace=CustomMetrics,metricValue=1,defaultValue=0
```

The generated metric was available under:

```text
Namespace:  CustomMetrics
MetricName: RejectedSSHAttempts
```

---

## Step 3 - Generate Test Traffic

### Accepted HTTP Traffic

HTTP traffic was sent to the EC2 instance on port 80:

```bash
for i in 1 2 3; do
  curl -s -o /dev/null \
    -w "HTTP %{http_code}\n" \
    "http://$PUBLIC_IP/"
done
```

The requests returned:

```text
HTTP 200
HTTP 200
HTTP 200
```

This confirmed that port 80 traffic was being accepted.

### Rejected SSH Traffic

The following loop generated repeated SSH connection attempts against TCP port 22:

```bash
for i in $(seq 1 110); do
  nc -z -w1 "$PUBLIC_IP" 22 2>/dev/null || true

  if [ $((i % 20)) -eq 0 ]; then
    echo "$i/110 attempts sent"
  fi
done
```

Because there was no security group rule allowing TCP 22, these attempts were rejected and recorded by VPC Flow Logs.

### Multi-Port Probe

A multi-port probe was also generated:

```bash
for port in \
  21 23 25 110 143 443 445 465 587 993 995 \
  1433 1521 2049 3306 3389 5432 5900 5985 \
  6379 8080 8443 9200 9300 27017
do
  nc -z -w1 "$PUBLIC_IP" "$port" 2>/dev/null || true
done

echo "Port probe sent"
```

This created rejected traffic across more than 20 distinct destination ports, allowing the port-scan detection query to return a result.

### Evidence

![Accepted and rejected traffic generation](screenshots/01-enable-flow-logs-and-generate-test-traffic.png)

> The screenshot was captured while the SSH loop was still running. It shows successful HTTP `200` responses and the rejected-SSH test in progress.

---

# Step 4 - Analyze VPC Flow Logs with CloudWatch Logs Insights

The CloudWatch Logs Insights log group used for all queries was:

```text
/aws/vpc/m8-lab4-flowlogs
```

---

## Query 1 - Top 10 Destination IP Addresses

The first query identified destination IP addresses receiving the highest amount of accepted traffic.

```sql
filter action = "ACCEPT"
| stats sum(bytes) as totalBytes by dstAddr
| sort totalBytes desc
| limit 10
```

The query returned 10 destination addresses. The addresses visible in the result included:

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

The private VPC address `10.30.1.93` was the largest destination by accepted byte volume in the displayed result.

### Interpretation

This query is useful for identifying:

- high-volume destinations
- unexpected outbound communication
- unusual data-transfer patterns
- systems that receive most network traffic

### Evidence

![Top 10 destination IP addresses](screenshots/02-quesy-flow-log-top-10-destination-ips.png)

---

## Query 2 - Rejected SSH Attempts

The second query searched specifically for rejected connections to TCP port 22.

```sql
fields @timestamp, srcAddr, dstPort
| filter dstPort = 22 and action = "REJECT"
| stats count() as attempts by srcAddr
| sort attempts desc
```

The result contained multiple source IP addresses attempting SSH against the instance.

The dominant source shown in the visualization was:

```text
141.7.125.227
```

Other rejected SSH source addresses visible in the query result included:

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

### Interpretation

The large number of rejected TCP/22 attempts from the test source demonstrates what an SSH brute-force or repeated probing pattern looks like in Flow Logs.

The public instance also received rejected SSH traffic from other internet addresses. This illustrates an important operational point: internet-facing resources can receive unsolicited scanning even when SSH is closed.

The lab-generated traffic should not itself be classified as a real attack. It was intentionally generated to validate detection logic.

### Evidence

![Rejected SSH attempts query](screenshots/03-quesy-flow-log-rejected-ssh-attempts.png)

---

## Query 3 - Port Scanning Detection

The third query searched for source addresses attempting connections to more than 20 distinct rejected destination ports.

```sql
fields @timestamp, srcAddr, dstPort
| filter action = "REJECT"
| stats count_distinct(dstPort) as uniquePorts by srcAddr
| filter uniquePorts > 20
| sort uniquePorts desc
```

The query returned one source meeting the configured threshold:

```text
141.7.125.227
```

This matches the controlled multi-port probe generated during the lab.

### Security Finding

**Potential port scan detected**

- Source: `141.7.125.227`
- Detection rule: more than 20 distinct rejected destination ports
- Action: investigated and correlated the source with the controlled lab-generated port probe
- Classification: simulated security event for validation

In a production environment, the same pattern from an unknown external source would warrant additional investigation and potentially blocking or automated threat-response actions.

### Evidence

![Port scan detection query](screenshots/04-quesy-flow-log-port-scanning-detection.png)

---

# Step 5 - Create the CloudWatch Alarm

A CloudWatch alarm was created to monitor the custom metric produced by the SSH rejection metric filter.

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

Alarm configuration:

| Setting | Value |
|---|---|
| Alarm name | `rejected-ssh-attempts` |
| Namespace | `CustomMetrics` |
| Metric | `RejectedSSHAttempts` |
| Statistic | `Sum` |
| Period | `300` seconds |
| Evaluation periods | `1` |
| Threshold | `100` |
| Comparison | `GreaterThanThreshold` |
| Notification | SNS `m8-lab4-security-alerts` |

The alarm was checked using:

```bash
aws cloudwatch describe-alarms \
  --alarm-names rejected-ssh-attempts \
  --query 'MetricAlarms[0].StateValue' \
  --output text
```

During verification, the alarm was observed in `INSUFFICIENT_DATA` before a current five-minute metric window contained enough data. This state means the alarm exists but does not yet have sufficient recent metric data to evaluate the threshold.

To force an `ALARM` state, the 110-attempt SSH rejection loop must be run again while the alarm is active. Because the comparison operator is `GreaterThanThreshold`, the five-minute sum must exceed 100, so at least 101 matching rejected SSH events are required in the evaluation period.

### Evidence

![CloudWatch alarm verification](screenshots/05-cloudwatch-alram.png)

> Note: the attached screenshot confirms the alarm verification command was executed. For the strongest submission evidence, an additional screenshot showing the returned `ALARM` or `OK` state in the terminal or CloudWatch console would be preferable.

---

# Findings

## 1. Accepted HTTP Traffic

Port 80 was explicitly allowed by the security group and returned HTTP `200`, producing `ACCEPT` Flow Log records.

**Risk:** Low. This was intended lab traffic.

---

## 2. Rejected SSH Attempts

Repeated connections to TCP port 22 were rejected because no SSH security group rule existed.

**Security significance:** High if generated by an unknown source in production.

Repeated SSH connection attempts can indicate:

- SSH brute-force activity
- automated vulnerability scanning
- credential attacks
- reconnaissance

The security group successfully prevented the connections.

---

## 3. Port Scan Pattern

The Flow Logs Insights query identified a source that attempted connections to more than 20 unique rejected ports.

**Security significance:** High if unexpected.

A broad multi-port probe is a common reconnaissance technique used to identify exposed network services before exploitation attempts.

In this lab, the result was intentionally generated for detection testing.

---

# Recommendations

1. **Keep SSH closed to the public internet**

   Do not expose TCP/22 to `0.0.0.0/0`. If administrative SSH is required, restrict it to trusted CIDR ranges or use AWS Systems Manager Session Manager.

2. **Enable Amazon GuardDuty**

   GuardDuty can analyze VPC Flow Logs and other AWS telemetry for suspicious scanning, brute-force attempts, and other threat patterns.

3. **Create automated alerts for repeated rejected traffic**

   Use CloudWatch metric filters and alarms to notify security personnel when rejected connections exceed expected baselines.

4. **Use least-privilege security group rules**

   Only expose ports and protocols required by the workload.

5. **Review Flow Logs regularly**

   Flow Logs should be reviewed for unexpected source IP addresses, destination ports, traffic spikes, and repeated rejected connections.

6. **Consider centralized log retention**

   Production Flow Logs should normally be retained longer than the seven-day lab setting and sent to a centralized logging or SIEM platform where appropriate.

7. **Correlate before blocking**

   A high number of rejected connections does not by itself prove compromise. Correlate the source IP, destination ports, timing, application logs, GuardDuty findings, and known testing activity before taking enforcement action.

---

# Verification Checklist

| Requirement | Status |
|---|---|
| VPC environment created | ✅ |
| EC2 web target running | ✅ |
| HTTP port 80 allowed | ✅ |
| SSH port 22 intentionally blocked | ✅ |
| VPC Flow Logs enabled | ✅ |
| Flow Logs delivering to CloudWatch | ✅ |
| Traffic type set to `ALL` | ✅ |
| Accepted HTTP traffic generated | ✅ |
| Rejected SSH traffic generated | ✅ |
| Multi-port probe generated | ✅ |
| Query 1 completed | ✅ |
| Query 2 completed | ✅ |
| Query 3 completed | ✅ |
| Security concern identified | ✅ |
| `RejectedSSHAttempts` custom metric available | ✅ |
| CloudWatch alarm created | ✅ |
| SNS alarm action configured | ✅ |
| Analysis documented | ✅ |

---

# Conclusion

This lab successfully demonstrated the complete VPC Flow Log monitoring workflow:

```text
Network Traffic
      |
      v
VPC Flow Logs
      |
      v
CloudWatch Logs
/aws/vpc/m8-lab4-flowlogs
      |
      +----------------------+
      |                      |
      v                      v
Logs Insights         Metric Filter
Queries               RejectedSSHAttempts
      |                      |
      v                      v
Traffic Analysis      Custom CloudWatch Metric
                             |
                             v
                     CloudWatch Alarm
                             |
                             v
                       SNS Notification
```

The exercise showed how VPC Flow Logs provide visibility beyond security group configuration. They reveal what traffic is actually being attempted, including both accepted connections and traffic rejected by network controls.

The CloudWatch Logs Insights queries successfully identified accepted traffic, repeated rejected SSH attempts, and a simulated multi-port scanning pattern. The custom metric and alarm provide a foundation for automated detection of excessive rejected SSH traffic.
