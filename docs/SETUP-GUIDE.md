# Mini-SIEM Setup Guide

## Overview

This is your personal mini-SIEM (Security Information and Event Management) system built with the Elastic Stack. Think of it as a "mini-Splunk" for your home lab.

**What you're building:**
- Centralized log collection from Windows devices
- Searchable log storage with Elasticsearch
- Visualization and dashboards with Kibana
- Security monitoring and alerting capabilities

---

## Prerequisites

### Required
- Windows 10/11 laptop/desktop
- Docker Desktop for Windows (with WSL 2)
- At least 8GB RAM (16GB recommended)
- 20GB free disk space

### Download Links
- **Docker Desktop**: https://www.docker.com/products/docker-desktop/
- **Winlogbeat**: https://www.elastic.co/downloads/beats/winlogbeat
- **Filebeat** (optional): https://www.elastic.co/downloads/beats/filebeat

---

## Step 1: Install Docker Desktop

1. Download Docker Desktop from the link above
2. Install with default settings (ensure WSL 2 backend is enabled)
3. Start Docker Desktop
4. Verify installation:
   ```powershell
   docker --version
   docker compose version
   ```

---

## Step 2: Start Elasticsearch + Kibana

1. Open PowerShell or Command Prompt
2. Navigate to this project directory:
   ```powershell
   cd D:\SelfTools\miniSiem
   ```

3. Start the stack:
   ```powershell
   docker compose up -d
   ```

4. Wait 1-2 minutes for services to start. Check status:
   ```powershell
   docker compose ps
   ```

5. Verify Elasticsearch is running:
   ```powershell
   curl http://localhost:9200
   ```
   You should see JSON with cluster info.

6. Open Kibana in browser:
   ```
   http://localhost:5601
   ```

**Stopping the stack:**
```powershell
docker compose down
```

**Viewing logs:**
```powershell
docker compose logs -f elasticsearch
docker compose logs -f kibana
```

---

## Step 3: Install Winlogbeat (Windows Event Log Collection)

### Download and Extract

1. Download Winlogbeat from Elastic website
2. Extract to `C:\Program Files\Winlogbeat\`
3. Copy the configuration file from this project:
   ```powershell
   # Run as Administrator
   Copy-Item "D:\SelfTools\miniSiem\beats-configs\winlogbeat.yml" -Destination "C:\Program Files\Winlogbeat\winlogbeat.yml"
   ```

### Install as Windows Service

Open PowerShell **as Administrator**:

```powershell
cd "C:\Program Files\Winlogbeat"

# Test configuration
.\winlogbeat.exe test config -c .\winlogbeat.yml

# Test connection to Elasticsearch
.\winlogbeat.exe test output

# Install as Windows service
.\install-service-winlogbeat.ps1

# Start the service
Start-Service winlogbeat

# Check status
Get-Service winlogbeat
```

### Verify Data is Flowing

1. Wait 1-2 minutes
2. Check Elasticsearch for data:
   ```powershell
   curl http://localhost:9200/_cat/indices?v
   ```
   You should see `winlogbeat-*` indices.

3. In Kibana, go to **Management → Stack Management → Index Management**
   - You should see winlogbeat indices

---

## Step 4: Configure Kibana Data Views

1. In Kibana, go to **Management → Stack Management → Data Views**
2. Click **Create data view**
3. Configure:
   - **Name**: `Windows Event Logs`
   - **Index pattern**: `winlogbeat-*`
   - **Timestamp field**: `@timestamp`
4. Click **Save data view**

---

## Step 5: Explore Your Logs

### Using Discover

1. Go to **Analytics → Discover**
2. Select the **Windows Event Logs** data view
3. Set time range (e.g., Last 15 minutes)
4. You should see Windows events streaming in

### Example Searches (KQL)

Try these in the search bar:

```kql
# Failed login attempts
event.code: 4625

# Successful logins
event.code: 4624

# User logon events from last hour
event.code: 4624 and @timestamp > now-1h

# Security events only
winlog.channel: "Security"

# PowerShell script execution
event.code: 4104

# Events from specific user
winlog.event_data.TargetUserName: "YourUsername"

# High severity events
event.severity: 4 or event.severity: 5
```

---

## Step 6: Create Your First Dashboard

### Example: Failed Login Attempts Dashboard

1. Go to **Analytics → Dashboard**
2. Click **Create dashboard**
3. Click **Create visualization**

#### Visualization 1: Failed Logins Over Time

- **Type**: Line chart
- **Filter**: `event.code: 4625`
- **Vertical axis**: Count
- **Horizontal axis**: @timestamp (per hour)

#### Visualization 2: Top Source IPs for Failed Logins

- **Type**: Table or Bar chart
- **Filter**: `event.code: 4625`
- **Rows**: `source.ip`
- **Metrics**: Count

#### Visualization 3: Failed Login Attempts by User

- **Type**: Bar chart
- **Filter**: `event.code: 4625`
- **Horizontal axis**: `winlog.event_data.TargetUserName`
- **Vertical axis**: Count

4. Save dashboard as "Security Monitoring"

---

## Important Windows Event IDs

| Event ID | Description | Channel |
|----------|-------------|---------|
| 4624 | Successful login | Security |
| 4625 | Failed login attempt | Security |
| 4634 | Account logoff | Security |
| 4648 | Login with explicit credentials | Security |
| 4672 | Special privileges assigned (admin login) | Security |
| 4720 | User account created | Security |
| 4726 | User account deleted | Security |
| 4728 | User added to global group | Security |
| 4732 | User added to local group | Security |
| 4740 | User account locked out | Security |
| 7045 | New service installed | System |
| 4104 | PowerShell script block execution | PowerShell/Operational |
| 4688 | Process creation (if enabled) | Security |

---

## Troubleshooting

### Elasticsearch won't start
- Check Docker Desktop is running
- Ensure you have enough RAM (at least 4GB available)
- Check logs: `docker compose logs elasticsearch`
- Try reducing memory in docker-compose.yml:
  ```yaml
  ES_JAVA_OPTS=-Xms1g -Xmx1g  # Instead of 2g
  ```

### Winlogbeat service won't start
- Verify configuration: `.\winlogbeat.exe test config`
- Check Elasticsearch is reachable: `curl http://localhost:9200`
- View service logs:
  ```powershell
  Get-EventLog -LogName Application -Source winlogbeat -Newest 50
  ```

### No data in Kibana
1. Verify Winlogbeat is running: `Get-Service winlogbeat`
2. Check indices exist: `curl http://localhost:9200/_cat/indices?v`
3. Refresh data view in Kibana
4. Verify time range in Discover (try "Last 24 hours")

---

## Next Steps

### Level 1: Basic SIEM (You are here)
- [x] Collect Windows Event Logs
- [x] Search logs in Kibana
- [x] Create basic dashboards

### Level 2: Enhanced Monitoring
- [ ] Install Sysmon for detailed process monitoring
- [ ] Add custom log files with Filebeat
- [ ] Create detection rules for common attacks
- [ ] Set up email alerts

### Level 3: Advanced Features
- [ ] Add Logstash for log parsing/enrichment
- [ ] Integrate threat intelligence feeds
- [ ] Build SOC-style dashboard
- [ ] Create custom detection rules for:
  - Brute force attacks
  - Lateral movement
  - Privilege escalation
  - Malware indicators

### Level 4: Custom Python SIEM
- [ ] Build custom log collector in Python
- [ ] Design custom storage backend
- [ ] Create FastAPI-based search interface
- [ ] Build custom alerting engine

---

## Resources

### Elastic Stack Documentation
- Elasticsearch: https://www.elastic.co/guide/en/elasticsearch/reference/current/index.html
- Kibana: https://www.elastic.co/guide/en/kibana/current/index.html
- Winlogbeat: https://www.elastic.co/guide/en/beats/winlogbeat/current/index.html

### Cybersecurity Resources
- Sysmon: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- Windows Event IDs: https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/
- MITRE ATT&CK: https://attack.mitre.org/

### For Your CV
"Built a mini-SIEM using the Elastic Stack (Elasticsearch, Kibana, Winlogbeat) to collect, index, and analyze security events from Windows systems. Created custom dashboards for security monitoring and threat detection."

---

## Support

If you encounter issues:
1. Check the Troubleshooting section above
2. Review Docker logs: `docker compose logs`
3. Check Winlogbeat logs: `C:\ProgramData\winlogbeat\Logs\`
4. Verify all services are running:
   ```powershell
   docker compose ps
   Get-Service winlogbeat
   ```
