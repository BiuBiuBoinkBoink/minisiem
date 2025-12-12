# Detection Rules for Mini-SIEM

This document contains detection rules for common security threats. Use these to create Kibana alerts or custom detection logic.

---

## 1. Authentication Attacks

### 1.1 Brute Force Login Attempts

**Attack Type:** Password guessing, brute force

**Detection Logic:**
- More than 10 failed login attempts (Event ID 4625)
- From the same source IP
- Within 5 minutes

**KQL Query:**
```kql
event.code: 4625
```

**Aggregation:**
- Group by: `source.ip`
- Count > 10 in 5 minutes

**Severity:** HIGH

**False Positives:**
- Users forgetting passwords
- Misconfigured applications

**Response:**
1. Block source IP at firewall
2. Check if account locked (Event 4740)
3. Contact account owner
4. Review for successful logins after failed attempts

---

### 1.2 Password Spray Attack

**Attack Type:** Trying common passwords against many accounts

**Detection Logic:**
- Multiple failed logins (Event 4625)
- Different usernames
- Same source IP
- Within short time window

**KQL Query:**
```kql
event.code: 4625
```

**Aggregation:**
- Group by: `source.ip`
- Unique count of `winlog.event_data.TargetUserName.keyword` > 5
- Time window: 10 minutes

**Severity:** HIGH

**Response:**
1. Block source IP immediately
2. Force password reset for affected accounts
3. Enable MFA if not already active

---

### 1.3 Successful Login After Multiple Failed Attempts

**Attack Type:** Successful brute force

**Detection Logic:**
1. Multiple failed logins (Event 4625)
2. Followed by successful login (Event 4624)
3. Same source IP and target user

**KQL Query:**
```kql
(event.code: 4625 or event.code: 4624) and source.ip: <detected_ip> and winlog.event_data.TargetUserName: <user>
```

**Severity:** CRITICAL

**Response:**
1. **IMMEDIATE ACTION REQUIRED**
2. Disable compromised account
3. Reset password
4. Review account activity
5. Check for lateral movement

---

### 1.4 Login from Unusual Location

**Attack Type:** Credential theft, account compromise

**Detection Logic:**
- Successful login (Event 4624)
- From IP/location not previously seen for this user
- Or impossible travel (two locations too far apart in short time)

**Requires:** Baseline of normal user behavior

**Severity:** MEDIUM

**Response:**
1. Contact user to verify login
2. If not authorized, reset password
3. Review recent account activity

---

## 2. Privilege Escalation

### 2.1 Unexpected Admin Login

**Attack Type:** Privilege escalation, stolen credentials

**Detection Logic:**
- Privileged account login (Event 4672)
- From unusual source IP
- Or outside business hours

**KQL Query:**
```kql
event.code: 4672
```

**Filter:**
- Exclude known admin IPs/systems
- Flag logins outside 8 AM - 6 PM

**Severity:** HIGH

**Response:**
1. Verify with account owner immediately
2. Check for suspicious activity by that account
3. Review logs for privilege abuse

---

### 2.2 User Added to Administrators Group

**Attack Type:** Privilege escalation

**Detection Logic:**
- User added to privileged group (Event 4732, 4728)
- Group: Administrators, Domain Admins, etc.

**KQL Query:**
```kql
event.code: (4732 or 4728) and winlog.event_data.TargetUserName: (*admin* or *Domain*)
```

**Severity:** CRITICAL

**Response:**
1. Verify change was authorized
2. Check who made the change (`winlog.event_data.SubjectUserName`)
3. If unauthorized, remove user from group immediately
4. Investigate the account that made the change

---

### 2.3 Scheduled Task Created

**Attack Type:** Persistence, privilege escalation

**Detection Logic:**
- Scheduled task created (Event 4698)
- By non-admin user
- Or task runs with SYSTEM privileges

**KQL Query:**
```kql
event.code: 4698
```

**Check:**
- `winlog.event_data.TaskContent` for suspicious commands
- Execution account

**Severity:** MEDIUM

**Response:**
1. Review task details
2. Check if legitimate
3. Delete if malicious: `schtasks /delete /tn <TaskName>`

---

## 3. Persistence Mechanisms

### 3.1 New Service Installation

**Attack Type:** Malware persistence

**Detection Logic:**
- New service installed (Event 7045)
- Service path in suspicious location (temp, appdata, downloads)

**KQL Query:**
```kql
event.code: 7045 and winlog.event_data.ImagePath: (*\\temp\\* or *\\appdata\\* or *\\downloads\\*)
```

**Severity:** HIGH

**Response:**
1. Stop service immediately: `sc stop <ServiceName>`
2. Analyze binary with VirusTotal
3. Delete if malicious: `sc delete <ServiceName>`
4. Hunt for related IOCs

---

### 3.2 Autorun Registry Key Modified

**Attack Type:** Persistence

**Detection Logic:**
- Registry modification (Event 4657)
- In autorun locations:
  - `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
  - `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

**KQL Query:**
```kql
event.code: 4657 and winlog.event_data.ObjectName: (*\\CurrentVersion\\Run*)
```

**Severity:** MEDIUM

**Response:**
1. Check value name and data
2. Verify binary is legitimate
3. Remove if malicious

---

### 3.3 WMI Event Subscription

**Attack Type:** Fileless persistence

**Detection Logic:**
- WMI event consumer created (Event 5861)
- Or WMI filter/binding created

**KQL Query:**
```kql
event.code: 5861
```

**Severity:** HIGH

**Response:**
1. List WMI subscriptions:
   ```powershell
   Get-WMIObject -Namespace root\Subscription -Class __EventFilter
   Get-WMIObject -Namespace root\Subscription -Class __EventConsumer
   ```
2. Remove malicious subscriptions

---

## 4. Lateral Movement

### 4.1 RDP Login to Multiple Systems

**Attack Type:** Lateral movement

**Detection Logic:**
- RDP login (Event 4624, Logon Type 10)
- Same user account
- Multiple destination systems
- Within short time window (e.g., 1 hour)

**KQL Query:**
```kql
event.code: 4624 and winlog.logon.type: "10"
```

**Aggregation:**
- Group by: `user.name`
- Unique count of `host.name` > 3
- Time: 1 hour

**Severity:** MEDIUM to HIGH

**Response:**
1. Verify activity is authorized
2. Check for other suspicious activity from that account
3. Review accessed systems for compromise

---

### 4.2 PsExec Usage

**Attack Type:** Remote code execution, lateral movement

**Detection Logic:**
- Service installation with "PSEXESVC" name (Event 7045)
- Or event log source "PSEXESVC"

**KQL Query:**
```kql
winlog.event_data.ServiceName: *psexec* or winlog.event_data.ImagePath: *psexec*
```

**Severity:** HIGH

**Response:**
1. Identify source system
2. Verify usage is authorized (IT admin activity)
3. If unauthorized, isolate systems
4. Hunt for malware deployment

---

### 4.3 Network Share Access

**Attack Type:** Data exfiltration, lateral movement

**Detection Logic:**
- Network share access (Event 5140)
- From unusual source
- Or accessing sensitive shares (Finance, HR, C$, ADMIN$)

**KQL Query:**
```kql
event.code: 5140 and winlog.event_data.ShareName: (*$* or *finance* or *hr* or *sensitive*)
```

**Severity:** MEDIUM

**Response:**
1. Verify access is authorized
2. Check volume of data accessed
3. Review user permissions

---

## 5. Command & Control

### 5.1 Suspicious PowerShell Execution

**Attack Type:** Command execution, C2 communication

**Detection Logic:**
- PowerShell script block execution (Event 4104)
- Contains suspicious keywords:
  - `Invoke-Expression`, `IEX`
  - `DownloadString`, `WebClient`
  - `bypass`, `hidden`, `noprofile`
  - `EncodedCommand`
  - Base64 encoded commands

**KQL Query:**
```kql
event.code: 4104 and powershell.file.script_block_text: (
  *Invoke-Expression* or *IEX* or *DownloadString* or
  *WebClient* or *bypass* or *hidden* or
  *EncodedCommand* or *FromBase64String*
)
```

**Severity:** HIGH

**Response:**
1. Decode and analyze script
2. Check network connections from host
3. Hunt for persistence mechanisms
4. Isolate if confirmed malicious

---

### 5.2 Unusual Outbound Network Connection

**Attack Type:** C2 communication, data exfiltration

**Detection Logic:**
- Process making outbound connection
- To non-standard port (not 80, 443)
- Or to suspicious destination

**Requires:** Network traffic logs or Sysmon Event 3

**KQL Query:**
```kql
event.code: 3 and destination.port: (not 80 and not 443)
```

**Severity:** MEDIUM

**Response:**
1. Check destination IP/domain reputation
2. Identify process making connection
3. Block if malicious
4. Hunt for related activity

---

## 6. Data Exfiltration

### 6.1 Large File Copy to USB

**Attack Type:** Data theft

**Detection Logic:**
- File creation on removable media (requires auditing)
- Large file sizes
- Or many files in short time

**Requires:** File auditing enabled

**Severity:** MEDIUM

**Response:**
1. Verify user authorization
2. Check file contents if sensitive
3. Review USB usage policy

---

### 6.2 Cloud Storage Upload

**Attack Type:** Data exfiltration

**Detection Logic:**
- Large outbound traffic
- To cloud storage domains (Dropbox, Google Drive, OneDrive)
- From unexpected users/systems

**Requires:** Proxy/firewall logs

**Severity:** MEDIUM

**Response:**
1. Identify files uploaded
2. Verify business need
3. Check for policy violations

---

## 7. Defense Evasion

### 7.1 Security Event Log Cleared

**Attack Type:** Evidence destruction, anti-forensics

**Detection Logic:**
- Event log cleared (Event 1102)

**KQL Query:**
```kql
event.code: 1102
```

**Severity:** CRITICAL

**This is one of the strongest indicators of malicious activity.**

**Response:**
1. **IMMEDIATE ESCALATION**
2. Identify who cleared logs
3. Restore from centralized logging (your SIEM)
4. Assume breach, initiate incident response
5. Forensic analysis of system
6. Check for malware/backdoors

---

### 7.2 Windows Defender Disabled

**Attack Type:** Defense evasion

**Detection Logic:**
- Defender service stopped (Event 7036, Service: WinDefend)
- Defender real-time protection disabled

**KQL Query:**
```kql
event.code: 7036 and winlog.event_data.param1: *WinDefend* and winlog.event_data.param2: *stopped*
```

**Severity:** HIGH

**Response:**
1. Re-enable immediately
2. Full system scan
3. Check who disabled it
4. Hunt for malware that may have disabled it

---

### 7.3 Audit Policy Disabled

**Attack Type:** Blinding detection

**Detection Logic:**
- Audit policy changed (Event 4719)
- To disable logging

**KQL Query:**
```kql
event.code: 4719
```

**Severity:** HIGH

**Response:**
1. Re-enable audit policy immediately
2. Investigate who made change
3. Review system for compromise

---

## 8. Malware Indicators

### 8.1 Windows Defender Malware Detection

**Attack Type:** Malware

**Detection Logic:**
- Defender detected malware (Event 1116, 1117)

**KQL Query:**
```kql
winlog.channel: "Microsoft-Windows-Windows Defender/Operational" and event.code: (1116 or 1117)
```

**Severity:** HIGH

**Response:**
1. Check if Defender quarantined/removed it
2. Full system scan
3. Review threat name and path
4. Hunt for related IOCs
5. Check VirusTotal for file hash

---

### 8.2 Process Execution from Suspicious Location

**Attack Type:** Malware execution

**Detection Logic:**
- Process creation (Event 4688 or Sysmon Event 1)
- From suspicious paths:
  - `C:\Users\*\AppData\Roaming\*`
  - `C:\Windows\Temp\*`
  - `C:\Temp\*`
  - `C:\ProgramData\*`

**Requires:** Process creation auditing or Sysmon

**Severity:** MEDIUM

**Response:**
1. Analyze binary
2. Check VirusTotal
3. Delete if malicious
4. Hunt for persistence

---

## 9. Account Manipulation

### 9.1 User Account Created

**Attack Type:** Persistence, backdoor

**Detection Logic:**
- User account created (Event 4720)
- Especially outside business hours
- Or by non-HR/IT account

**KQL Query:**
```kql
event.code: 4720
```

**Severity:** MEDIUM

**Response:**
1. Verify creation was authorized
2. Check account permissions
3. Disable if unauthorized
4. Investigate creating account

---

### 9.2 User Account Enabled

**Attack Type:** Re-activating compromised/dormant account

**Detection Logic:**
- Disabled account enabled (Event 4722)

**KQL Query:**
```kql
event.code: 4722
```

**Severity:** MEDIUM

**Response:**
1. Verify authorization
2. Check account activity
3. Review why it was disabled

---

## 10. System Configuration Changes

### 10.1 Firewall Rule Added

**Attack Type:** Allow C2 traffic, open backdoor

**Detection Logic:**
- Firewall rule added (Event 2004, 2005)
- Allowing inbound traffic
- On unusual ports

**Requires:** Windows Firewall logging

**Severity:** MEDIUM

**Response:**
1. Review rule details
2. Verify authorization
3. Remove if malicious

---

### 10.2 Group Policy Modification

**Attack Type:** Domain-wide compromise

**Detection Logic:**
- GPO modified (Event 5136, 5137)

**KQL Query:**
```kql
event.code: (5136 or 5137)
```

**Severity:** HIGH (in domain environment)

**Response:**
1. Review changes
2. Verify authorization
3. Revert if malicious

---

## Detection Rule Priority

### Critical (Investigate Immediately)
- Event log cleared (1102)
- Successful login after brute force
- User added to Administrators group
- GPO modification

### High (Investigate Within 1 Hour)
- Brute force attempts
- Privilege escalation attempts
- Suspicious PowerShell
- New service installation
- Defender disabled

### Medium (Investigate Within 8 Hours)
- Password spray
- Lateral movement
- Unusual admin login
- Registry modification
- Account creation

### Low/Informational
- Failed logins (< threshold)
- Normal admin activity
- Scheduled maintenance

---

## Implementing Detection Rules

### In Kibana Alerting

1. Go to **Stack Management → Alerts and Insights → Rules**
2. Click **Create rule**
3. Choose **Elasticsearch query**
4. Configure:
   - Index: `winlogbeat-*`
   - Query: (KQL from above)
   - Threshold: as specified
   - Time window: as specified
5. Add actions (email, webhook, etc.)

### Custom Python Detection

See `/python-siem/detection-engine.py` (coming next) for custom detection logic.

---

## Tuning and False Positives

### Reducing False Positives

1. **Baseline Normal Activity:**
   - Track normal admin activity
   - Document scheduled tasks
   - Whitelist known-good IPs

2. **Context Matters:**
   - Failed logins during business hours may be legitimate
   - PowerShell by IT staff is normal
   - Consider user roles

3. **Adjust Thresholds:**
   - Start conservative (low thresholds)
   - Increase as you tune
   - Monitor alert fatigue

4. **Whitelist Known-Good:**
   - Add exceptions for legitimate activity
   - Document why whitelisted

---

## For Your CV

"Developed and implemented custom detection rules for Windows environments, identifying authentication attacks (brute force, password spray), privilege escalation, lateral movement, and defense evasion tactics. Tuned alerts to reduce false positives while maintaining high detection accuracy for critical security events."

---

## Resources

- **Sigma Rules:** https://github.com/SigmaHQ/sigma (community detection rules)
- **MITRE ATT&CK:** https://attack.mitre.org/ (attack techniques)
- **Windows Event ID Encyclopedia:** https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/
