# Security Monitoring Dashboard

This document describes how to build a comprehensive security monitoring dashboard in Kibana.

---

## Dashboard Overview

**Dashboard Name:** Security Operations Center (SOC) Dashboard

**Purpose:** Real-time security monitoring for Windows systems

**Data Source:** `winlogbeat-*`

**Refresh Rate:** 30 seconds (configurable)

---

## Panel Configurations

### Panel 1: Failed Login Attempts (Last 24 Hours)

**Visualization Type:** Metric

**Purpose:** Show total failed login attempts

**Configuration:**
- **Query (KQL):** `event.code: 4625`
- **Metric:** Count
- **Time range:** Last 24 hours
- **Color:** Red if > 50, Yellow if > 20, Green otherwise

**Why it matters:** High volume indicates potential brute force attack

---

### Panel 2: Failed Logins Over Time

**Visualization Type:** Line chart

**Purpose:** Trend analysis of failed login attempts

**Configuration:**
- **Query (KQL):** `event.code: 4625`
- **Horizontal axis:** `@timestamp` (per 1 hour)
- **Vertical axis:** Count of events
- **Time range:** Last 7 days

**Alert trigger:** Spike > 10 failed logins in 1 hour

---

### Panel 3: Top Users with Failed Logins

**Visualization Type:** Horizontal bar chart

**Purpose:** Identify accounts under attack

**Configuration:**
- **Query (KQL):** `event.code: 4625`
- **Breakdown:** `winlog.event_data.TargetUserName.keyword`
- **Metric:** Count
- **Size:** Top 10
- **Sort:** Descending by count

**Why it matters:** Repeated failures on one account = targeted attack

---

### Panel 4: Top Source IPs (Failed Logins)

**Visualization Type:** Table

**Purpose:** Identify attacking IPs

**Configuration:**
- **Query (KQL):** `event.code: 4625`
- **Rows:** `source.ip`
- **Columns:**
  - Count
  - `winlog.event_data.TargetUserName.keyword` (unique count)
- **Size:** Top 15
- **Sort:** By count descending

**Action:** Block IPs with > 20 failed attempts

---

### Panel 5: Successful Admin Logins

**Visualization Type:** Data table

**Purpose:** Track privileged account usage

**Configuration:**
- **Query (KQL):** `event.code: 4672`
- **Columns:**
  - `@timestamp`
  - `winlog.event_data.SubjectUserName.keyword`
  - `source.ip`
  - `host.name`
- **Size:** Last 50 events
- **Sort:** By timestamp descending

**Why it matters:** Unexpected admin logins = potential compromise

---

### Panel 6: New Services Installed

**Visualization Type:** Data table

**Purpose:** Detect persistence mechanisms

**Configuration:**
- **Query (KQL):** `event.code: 7045`
- **Columns:**
  - `@timestamp`
  - `winlog.event_data.ServiceName`
  - `winlog.event_data.ImagePath`
  - `host.name`
- **Size:** Last 20 events
- **Sort:** By timestamp descending

**Why it matters:** Malware often installs services for persistence

---

### Panel 7: PowerShell Script Execution

**Visualization Type:** Data table

**Purpose:** Monitor for malicious PowerShell activity

**Configuration:**
- **Query (KQL):** `event.code: 4104`
- **Columns:**
  - `@timestamp`
  - `winlog.event_data.ScriptBlockText` (truncated)
  - `user.name`
  - `host.name`
- **Size:** Last 30 events
- **Sort:** By timestamp descending

**Alert on:**
- Scripts containing: `Invoke-Expression`, `DownloadString`, `bypass`, `hidden`

---

### Panel 8: Account Lockouts

**Visualization Type:** Metric + Table

**Purpose:** Track locked accounts

**Configuration:**

**Metric:**
- **Query (KQL):** `event.code: 4740`
- **Metric:** Count
- **Time range:** Last 24 hours

**Table:**
- **Columns:**
  - `@timestamp`
  - `winlog.event_data.TargetUserName.keyword`
  - `source.ip`
- **Size:** Last 20 events

**Why it matters:** Indicates brute force or user issues

---

### Panel 9: Windows Defender Detections

**Visualization Type:** Table

**Purpose:** Track malware detections

**Configuration:**
- **Query (KQL):** `winlog.channel: "Microsoft-Windows-Windows Defender/Operational" and event.code: (1116 or 1117)`
- **Columns:**
  - `@timestamp`
  - `winlog.event_data.ThreatName`
  - `winlog.event_data.Path`
  - `host.name`
- **Size:** Last 50 events

**Why it matters:** Direct malware indicators

---

### Panel 10: Security Log Cleared

**Visualization Type:** Alert box + Table

**Purpose:** Detect evidence tampering

**Configuration:**
- **Query (KQL):** `event.code: 1102`
- **Metric:** Count (should be 0)
- **Alert:** Red background if count > 0
- **Table columns:**
  - `@timestamp`
  - `user.name`
  - `host.name`

**Why it matters:** Attackers clear logs to hide their tracks. This is a HIGH SEVERITY indicator.

---

## Dashboard Layout

```
┌─────────────────────────────────────────────────────────────┐
│  SECURITY OPERATIONS CENTER - Windows Environment          │
├─────────────────────────────────────────────────────────────┤
│  Failed Logins (24h)  │  Account Lockouts  │  Log Cleared   │
│       [Metric]        │     [Metric]       │   [Alert Box]  │
├─────────────────────────────────────────────────────────────┤
│  Failed Logins Over Time                                     │
│  [Line Chart - Full Width]                                   │
├─────────────────────────────────────────────────────────────┤
│  Top Users (Failed) │  Top Source IPs (Failed Logins)       │
│  [Bar Chart]        │  [Table]                               │
├─────────────────────────────────────────────────────────────┤
│  Successful Admin Logins                                     │
│  [Data Table - Full Width]                                   │
├─────────────────────────────────────────────────────────────┤
│  New Services       │  PowerShell Execution                  │
│  [Table]            │  [Table]                               │
├─────────────────────────────────────────────────────────────┤
│  Windows Defender Detections                                 │
│  [Table - Full Width]                                        │
└─────────────────────────────────────────────────────────────┘
```

---

## Setting Up the Dashboard

### Step 1: Create Dashboard

1. Go to **Analytics → Dashboard**
2. Click **Create dashboard**
3. Click **Settings** (gear icon):
   - **Name:** Security Operations Center
   - **Description:** Real-time security monitoring for Windows
   - **Time range:** Last 24 hours
   - **Refresh:** 30 seconds

### Step 2: Add Visualizations

For each panel above:

1. Click **Create visualization**
2. Select visualization type
3. Add KQL query in filter bar
4. Configure fields according to panel description
5. Click **Save and return**

### Step 3: Arrange Layout

- Drag panels to match the layout above
- Resize panels as needed
- Group related panels together

### Step 4: Save Dashboard

1. Click **Save**
2. Name: "Security Operations Center"
3. Check "Store time with dashboard"
4. Click **Save**

---

## Alert Rules to Create

### Alert 1: Brute Force Detection

**Name:** Brute Force Login Attempts

**Condition:**
- Failed login count > 10 in 5 minutes
- From same source IP

**Actions:**
- Email security team
- Create ticket
- Log to incident response system

**Kibana Configuration:**
```
Stack Management → Alerts and Insights → Rules → Create rule

Rule type: Elasticsearch query
Index: winlogbeat-*
Query: event.code: 4625
Group by: source.ip
Threshold: > 10
Time window: 5 minutes
```

---

### Alert 2: Security Log Cleared

**Name:** Security Event Log Cleared

**Condition:**
- Event code 1102 detected (ANY occurrence)

**Actions:**
- **CRITICAL ALERT** - Page on-call engineer
- Email security team immediately
- Lock affected system if possible

**Kibana Configuration:**
```
Rule type: Elasticsearch query
Index: winlogbeat-*
Query: event.code: 1102
Threshold: >= 1
Time window: 1 minute
Priority: Critical
```

---

### Alert 3: New Service Installation

**Name:** Suspicious Service Installation

**Condition:**
- New service installed (Event 7045)
- Service path contains suspicious keywords: temp, appdata, downloads

**Actions:**
- Email security team
- Add to investigation queue

**Kibana Configuration:**
```
Rule type: Elasticsearch query
Index: winlogbeat-*
Query: event.code: 7045 and winlog.event_data.ImagePath: (*temp* or *appdata* or *downloads*)
Threshold: >= 1
Time window: 5 minutes
```

---

### Alert 4: Multiple Failed Logins (Single Account)

**Name:** Account Under Attack

**Condition:**
- > 20 failed logins for same account in 1 hour

**Actions:**
- Email account owner
- Notify security team
- Consider temporary account lockdown

**Kibana Configuration:**
```
Rule type: Elasticsearch query
Index: winlogbeat-*
Query: event.code: 4625
Group by: winlog.event_data.TargetUserName.keyword
Threshold: > 20
Time window: 1 hour
```

---

## SOC Workflow

### Daily Tasks

1. **Morning Check (9 AM):**
   - Review dashboard
   - Check for overnight alerts
   - Investigate any anomalies

2. **Periodic Checks (Every 2 hours):**
   - Quick dashboard review
   - Verify no critical alerts

3. **End of Day (5 PM):**
   - Review full day activity
   - Document any incidents
   - Update threat intelligence

### Incident Response Steps

**When Alert Fires:**

1. **Triage:**
   - Check dashboard for context
   - Correlate with other events
   - Determine severity

2. **Investigate:**
   - Search Kibana for related events
   - Check source/destination IPs
   - Review user activity timeline

3. **Contain:**
   - Block malicious IPs at firewall
   - Disable compromised accounts
   - Isolate affected systems if needed

4. **Document:**
   - Log incident in tracking system
   - Save relevant Kibana searches
   - Create timeline of events

5. **Remediate:**
   - Remove malware
   - Reset compromised passwords
   - Patch vulnerabilities

6. **Learn:**
   - Update detection rules
   - Add new dashboard panels if needed
   - Train team on new attack pattern

---

## Advanced Enhancements

### Add Threat Intelligence

Enrich your logs with threat intel feeds:

1. **AbuseIPDB integration:**
   - Query IPs against known bad IPs
   - Tag events from malicious sources

2. **VirusTotal:**
   - Check file hashes
   - Tag malware detections

### Add Geolocation

Visualize login locations:

```kql
event.code: 4624
```

- Add map visualization
- Plot by `source.geo.location`
- Highlight unusual locations

### Add User Behavior Analytics

Create baselines:

- Normal login times per user
- Usual source IPs per user
- Typical PowerShell usage

Alert on deviations from baseline.

---

## For Your CV

**Sample Bullet Point:**

"Built and maintained a Security Operations Center (SOC) dashboard using Kibana, monitoring Windows security events including failed logins, service installations, and PowerShell execution. Configured automated alerts for brute force attacks, log tampering, and suspicious activity, reducing incident response time by tracking and visualizing security events in real-time."

---

## Resources

- **Windows Event ID Reference:** https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/
- **Kibana Alerting Guide:** https://www.elastic.co/guide/en/kibana/current/alerting-getting-started.html
- **MITRE ATT&CK Framework:** https://attack.mitre.org/
