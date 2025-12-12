# Mini-SIEM: Your Personal Security Lab

A complete, production-ready SIEM (Security Information and Event Management) system for your home lab. This project includes both an **ELK Stack deployment** (industry-standard) and a **custom Python-based SIEM** (for learning).

> **CV-Friendly:** Build real security skills and have impressive projects to show employers.

---

## What Is This?

Think of this as **"Splunk for your home lab"** - a centralized system that:

- **Collects logs** from your Windows/Linux machines
- **Stores and indexes** them for fast searching
- **Provides dashboards** to visualize security events
- **Detects threats** automatically with custom rules
- **Sends alerts** when suspicious activity is detected

---

## Two Approaches

### 🏆 Option A: ELK Stack (Recommended to Start)

**Industry-standard stack used by real companies**

- **Elasticsearch** - Stores and indexes logs
- **Kibana** - Search interface and dashboards
- **Winlogbeat/Filebeat** - Collects logs from machines

**Best for:**
- Getting hands-on with tools used in production
- Building a functional SIEM quickly
- Having something impressive for your CV

📂 **Get Started:** `docs/SETUP-GUIDE.md`

---

### 🔥 Option B: Custom Python SIEM

**Build your own SIEM from scratch**

- **Python collector agents** - Custom log collection
- **FastAPI** - RESTful APIs for ingestion and querying
- **PostgreSQL + TimescaleDB** - Time-series optimized storage
- **React dashboard** - Custom web interface

**Best for:**
- Deep understanding of how SIEMs work
- Full-stack development experience
- Maximum customization

📂 **Get Started:** `python-siem/README.md`

---

## What's Included

### 📚 Documentation

```
docs/
├── SETUP-GUIDE.md              # Complete ELK setup walkthrough
├── KQL-vs-SPL-GUIDE.md         # Kibana vs Splunk query languages
└── (More guides coming)
```

### 🎯 Detection Rules

```
dashboards/
├── security-monitoring-dashboard.md    # SOC dashboard design
└── detection-rules.md                  # Threat detection rules
```

### 🐍 Python SIEM

```
python-siem/
├── ARCHITECTURE.md             # System design and architecture
├── README.md                   # Getting started guide
├── collector_agent.py          # Windows log collector
├── ingestion_api.py            # Log ingestion API
├── query_api.py                # Search and analytics API
└── requirements.txt            # Python dependencies
```

### ⚙️ Configuration

```
beats-configs/
├── winlogbeat.yml              # Windows Event Log collection
└── filebeat.yml                # File-based log collection

docker-compose.yml              # ELK Stack deployment
```

---

## Quick Start: ELK Stack

### 1. Start Elasticsearch + Kibana

```bash
cd D:\SelfTools\miniSiem
docker compose up -d
```

**Access Kibana:** http://localhost:5601

### 2. Install Winlogbeat (Windows)

Download from: https://www.elastic.co/downloads/beats/winlogbeat

```powershell
# Copy config
Copy-Item beats-configs\winlogbeat.yml -Destination "C:\Program Files\Winlogbeat\"

# Install and start (Run as Administrator)
cd "C:\Program Files\Winlogbeat"
.\install-service-winlogbeat.ps1
Start-Service winlogbeat
```

### 3. Explore Your Logs

1. Open Kibana: http://localhost:5601
2. Go to **Management → Data Views**
3. Create data view: `winlogbeat-*`
4. Go to **Discover** to search logs

**Try this search:**
```kql
event.code: 4625  # Failed login attempts
```

📖 **Full guide:** `docs/SETUP-GUIDE.md`

---

## Quick Start: Python SIEM

### 1. Set Up Database

```bash
# Install PostgreSQL
# Create database
createdb siem_db
```

### 2. Install Python Dependencies

```bash
cd python-siem
pip install -r requirements.txt
```

### 3. Start APIs

```bash
# Terminal 1: Ingestion API
python ingestion_api.py

# Terminal 2: Query API
python query_api.py
```

### 4. Run Collector

```bash
# Edit collector_config.yaml first
python collector_agent.py
```

📖 **Full guide:** `python-siem/README.md`

---

## Key Features

### 🔍 Search & Analytics
- KQL (Kibana Query Language) search
- Time-based filtering
- Aggregations and statistics
- Full-text search

### 📊 Dashboards
- Security Operations Center (SOC) dashboard
- Failed login monitoring
- PowerShell execution tracking
- Service installation detection
- Malware detection (Windows Defender)

### 🚨 Threat Detection
- Brute force attacks
- Password spray attacks
- Privilege escalation
- Lateral movement
- Defense evasion (log clearing)
- Malware indicators

### 📧 Alerting
- Email notifications
- Webhook integration
- Custom alert rules
- Threshold-based alerts

---

## Learning Path

### Week 1-2: ELK Stack Basics
- [ ] Deploy Elasticsearch + Kibana with Docker
- [ ] Install Winlogbeat on Windows
- [ ] Create your first data view
- [ ] Learn basic KQL queries
- [ ] Build a simple dashboard

### Week 3-4: Advanced ELK
- [ ] Create security monitoring dashboard
- [ ] Set up detection rules
- [ ] Configure alerts
- [ ] Add Filebeat for custom logs
- [ ] Install Sysmon for enhanced monitoring

### Week 5-6: Python SIEM Foundation
- [ ] Set up PostgreSQL database
- [ ] Build ingestion API
- [ ] Create collector agent
- [ ] Test end-to-end log flow

### Week 7-8: Python SIEM Advanced
- [ ] Build query API
- [ ] Create detection engine
- [ ] Add alerting functionality
- [ ] Build simple web dashboard

---

## Use Cases

### 🏠 Home Lab Security
- Monitor your personal machines
- Detect unauthorized access attempts
- Track software installations
- Alert on suspicious activity

### 💼 Job Interviews
- Demonstrate practical SIEM knowledge
- Show understanding of log analysis
- Explain detection rule creation
- Discuss architecture decisions

### 📚 Learning & Certification
- Hands-on practice for Security+, CySA+
- Real-world experience for SOC roles
- Understanding of SIEM platforms
- Log analysis skills

### 🔬 Security Research
- Analyze malware behavior
- Test detection rules
- Develop custom IOCs
- Validate threat hunting queries

---

## For Your CV

### Sample Bullet Points

**For ELK Stack:**

"Deployed and configured the Elastic Stack (Elasticsearch, Kibana, Winlogbeat) to create a centralized SIEM for Windows security monitoring. Built custom dashboards for threat detection and configured automated alerts for brute force attacks, privilege escalation, and defense evasion techniques."

**For Python SIEM:**

"Architected and developed a custom SIEM system using Python, FastAPI, and PostgreSQL with TimescaleDB. Implemented RESTful APIs for log ingestion (handling 1000+ events/sec), custom detection engine with YAML-based rules, and real-time alerting capabilities."

**For Detection Rules:**

"Created and maintained 20+ detection rules for Windows environments covering MITRE ATT&CK techniques including credential access, privilege escalation, lateral movement, and defense evasion. Tuned rules to reduce false positives while maintaining high detection accuracy."

---

## Windows Event IDs Covered

### Authentication
- **4624** - Successful logon
- **4625** - Failed logon (brute force detection)
- **4634** - Account logoff
- **4672** - Admin privileges assigned
- **4740** - Account lockout

### Privilege Escalation
- **4728/4732** - User added to privileged group
- **4698** - Scheduled task created

### Persistence
- **7045** - New service installed
- **4657** - Registry modification

### Defense Evasion
- **1102** - Security log cleared (CRITICAL!)
- **7036** - Windows Defender stopped

### Malware
- **1116/1117** - Windows Defender detection

### PowerShell
- **4104** - Script block execution

---

## Architecture Comparison

### ELK Stack
```
Windows → Winlogbeat → Elasticsearch → Kibana → You
```
**Pros:** Industry-standard, great community, lots of features
**Cons:** Resource-heavy, Java-based, less customizable

### Python SIEM
```
Windows → Python Agent → FastAPI → PostgreSQL → Web UI → You
```
**Pros:** Lightweight, fully customizable, great learning
**Cons:** You build everything, less community support

---

## Project Structure

```
miniSiem/
├── README.md                       # This file
├── docker-compose.yml              # ELK Stack deployment
│
├── docs/                           # Documentation
│   ├── SETUP-GUIDE.md
│   └── KQL-vs-SPL-GUIDE.md
│
├── beats-configs/                  # Log collector configs
│   ├── winlogbeat.yml
│   └── filebeat.yml
│
├── dashboards/                     # Dashboard designs
│   ├── security-monitoring-dashboard.md
│   └── detection-rules.md
│
└── python-siem/                    # Custom Python SIEM
    ├── ARCHITECTURE.md
    ├── README.md
    ├── collector_agent.py
    ├── ingestion_api.py
    ├── query_api.py
    └── requirements.txt
```

---

## Next Level Features

### After Mastering the Basics

1. **Add Sysmon**
   - Process creation monitoring
   - Network connections
   - File creation events

2. **Threat Intelligence**
   - AbuseIPDB integration
   - VirusTotal file checking
   - Malicious IP blocking

3. **User Behavior Analytics**
   - Baseline normal activity
   - Detect anomalies
   - Impossible travel detection

4. **SOAR Integration**
   - Automated response actions
   - Ticket creation (Jira, ServiceNow)
   - Slack/Discord notifications

5. **Machine Learning**
   - Anomaly detection
   - Behavior clustering
   - Predictive analytics

---

## Troubleshooting

### ELK Stack

**Elasticsearch won't start:**
```bash
docker compose logs elasticsearch
# Check memory allocation in docker-compose.yml
```

**No data in Kibana:**
```bash
# Check Winlogbeat status
Get-Service winlogbeat

# Check Elasticsearch indices
curl http://localhost:9200/_cat/indices?v
```

### Python SIEM

**Database connection failed:**
- Verify PostgreSQL is running
- Check DATABASE_URL in Python files
- Test connection: `psql -U siem_user -d siem_db`

**Collector can't send logs:**
- Check API is running: `curl http://localhost:8000/health`
- Verify API key in `collector_config.yaml`
- Check firewall rules

---

## Resources

### ELK Stack
- **Elasticsearch:** https://www.elastic.co/guide/en/elasticsearch/reference/current/
- **Kibana:** https://www.elastic.co/guide/en/kibana/current/
- **Winlogbeat:** https://www.elastic.co/guide/en/beats/winlogbeat/current/

### Python Development
- **FastAPI:** https://fastapi.tiangolo.com/
- **SQLAlchemy:** https://www.sqlalchemy.org/
- **TimescaleDB:** https://docs.timescale.com/

### Security
- **MITRE ATT&CK:** https://attack.mitre.org/
- **Windows Event IDs:** https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/
- **Sysmon:** https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

### SIEM/SOC
- **Splunk Docs:** https://docs.splunk.com/ (for comparison)
- **SANS SOC:** https://www.sans.org/white-papers/
- **Cybersecurity Frameworks:** NIST, ISO 27001

---

## Community & Support

This is your personal learning project, but here are resources:

- **Elastic Community:** https://discuss.elastic.co/
- **Reddit:** r/cybersecurity, r/AskNetsec, r/blueteam
- **Discord:** Many cybersecurity learning servers
- **GitHub:** Search for "SIEM" or "log analysis" projects

---

## Contributing to Your Own Project

Ideas for expansion:

1. **Add more data sources**
   - Linux logs (SSH, sudo, cron)
   - Network logs (firewall, IDS/IPS)
   - Application logs (web servers, databases)

2. **Build mobile app**
   - React Native or Flutter
   - Push notifications for critical alerts
   - Dashboard on-the-go

3. **Integrate with other tools**
   - TheHive for case management
   - Cortex for automated analysis
   - MISP for threat intelligence

4. **Add compliance reports**
   - PCI-DSS requirements
   - HIPAA audit logs
   - GDPR data access logs

---

## License

This is your personal project for learning - use it however you want!

---

## Acknowledgments

Built for cybersecurity enthusiasts who want to:
- Learn by doing
- Build impressive portfolio projects
- Understand security tools deeply
- Break into the industry

**Now go build your SIEM and level up your security skills!** 🚀

---

## Contact & Feedback

This is your project! Customize it, break it, rebuild it, and make it your own.

Good luck with your cybersecurity journey! 🔒
