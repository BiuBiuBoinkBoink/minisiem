# Quick Start Guide - Get Running in 15 Minutes

This guide gets you from zero to searching logs in under 15 minutes.

---

## Option 1: ELK Stack (Easiest)

### Prerequisites
- Docker Desktop installed
- Windows machine

### Steps

**1. Start ELK Stack (2 minutes)**
```powershell
cd D:\SelfTools\miniSiem
docker compose up -d
```

Wait for services to start. Check status:
```powershell
docker compose ps
```

**2. Verify Elasticsearch (30 seconds)**
```powershell
curl http://localhost:9200
```

Should return JSON with cluster info.

**3. Open Kibana (30 seconds)**

Open browser: http://localhost:5601

Wait for Kibana to load (first time takes 1-2 minutes).

**4. Install Winlogbeat (5 minutes)**

Download: https://www.elastic.co/downloads/beats/winlogbeat

Extract to: `C:\Program Files\Winlogbeat\`

Copy config:
```powershell
Copy-Item "D:\SelfTools\miniSiem\beats-configs\winlogbeat.yml" -Destination "C:\Program Files\Winlogbeat\winlogbeat.yml"
```

**Edit the config** - change `localhost` to your Elasticsearch IP if not running on same machine.

Install service (PowerShell as Administrator):
```powershell
cd "C:\Program Files\Winlogbeat"
.\install-service-winlogbeat.ps1
Start-Service winlogbeat
```

Check status:
```powershell
Get-Service winlogbeat
```

**5. Create Data View in Kibana (2 minutes)**

1. In Kibana, go to **Management** (hamburger menu → Management)
2. Click **Data Views**
3. Click **Create data view**
4. Name: `Windows Events`
5. Index pattern: `winlogbeat-*`
6. Timestamp field: `@timestamp`
7. Click **Create data view**

**6. Search Logs! (1 minute)**

1. Go to **Discover** (hamburger menu → Discover)
2. Select **Windows Events** data view
3. Set time range: **Last 24 hours**

**Try these searches:**

```kql
event.code: 4625
```
(Failed login attempts)

```kql
event.code: 4624 and winlog.logon.type: "10"
```
(RDP logins)

```kql
winlog.channel: "Security" and event.severity: 4
```
(High severity security events)

**🎉 Done! You have a working SIEM!**

---

## Option 2: Python SIEM

### Prerequisites
- Python 3.11+
- PostgreSQL installed

### Steps

**1. Create Database (2 minutes)**
```bash
# Install PostgreSQL first if needed
createdb siem_db
psql siem_db

CREATE USER siem_user WITH PASSWORD 'siem_password';
GRANT ALL PRIVILEGES ON DATABASE siem_db TO siem_user;
\q
```

**2. Install Python Dependencies (3 minutes)**
```bash
cd D:\SelfTools\miniSiem\python-siem
pip install -r requirements.txt
```

**3. Start Ingestion API (1 minute)**
```bash
python ingestion_api.py
```

API running at: http://localhost:8000

Check health: http://localhost:8000/health

**4. Start Query API (1 minute)**

Open new terminal:
```bash
cd D:\SelfTools\miniSiem\python-siem
python query_api.py
```

API running at: http://localhost:8001

**5. Configure Collector (2 minutes)**

Edit `collector_config.yaml`:
```yaml
api:
  url: 'http://localhost:8000/api/v1/logs/batch'
  api_key: 'your-api-key-here'  # Match API key in ingestion_api.py
```

**6. Run Collector (1 minute)**

Test run:
```bash
python collector_agent.py once
```

If successful, run continuously:
```bash
python collector_agent.py
```

**7. Search Logs (2 minutes)**

Open browser: http://localhost:8001/docs

Try this query:
```
http://localhost:8001/api/v1/search?query=event_code:4625&page_size=10
```

Or use curl:
```bash
curl "http://localhost:8001/api/v1/search?query=event_code:4625"
```

**🎉 Done! Your custom SIEM is running!**

---

## Next Steps

### For ELK Stack
1. Read `docs/SETUP-GUIDE.md` for detailed setup
2. Read `docs/KQL-vs-SPL-GUIDE.md` to learn search syntax
3. Check `dashboards/security-monitoring-dashboard.md` to build dashboards
4. Review `dashboards/detection-rules.md` for threat detection

### For Python SIEM
1. Read `python-siem/ARCHITECTURE.md` for system design
2. Read `python-siem/README.md` for detailed usage
3. Build the detection engine (next phase)
4. Create a web dashboard (React/Vue)

---

## Troubleshooting

### ELK: Elasticsearch won't start
```bash
# Reduce memory if needed
# Edit docker-compose.yml:
ES_JAVA_OPTS=-Xms1g -Xmx1g  # Instead of 2g
docker compose down
docker compose up -d
```

### ELK: Winlogbeat not starting
```powershell
# Check config
cd "C:\Program Files\Winlogbeat"
.\winlogbeat.exe test config

# Check connection
.\winlogbeat.exe test output

# View logs
Get-EventLog -LogName Application -Source winlogbeat -Newest 10
```

### Python: Can't connect to database
```bash
# Test connection
psql -U siem_user -d siem_db

# If fails, check PostgreSQL is running
# Windows: services.msc → look for PostgreSQL
```

### Python: API won't start
```bash
# Check port not in use
netstat -ano | findstr :8000

# Try different port
uvicorn ingestion_api:app --port 8080
```

---

## Common Commands

### ELK Stack
```powershell
# Start
docker compose up -d

# Stop
docker compose down

# View logs
docker compose logs -f elasticsearch
docker compose logs -f kibana

# Restart
docker compose restart

# Check status
docker compose ps
```

### Python SIEM
```bash
# Start ingestion API
python ingestion_api.py

# Start query API
python query_api.py

# Run collector once (test)
python collector_agent.py once

# Run collector continuously
python collector_agent.py

# Check database
psql -U siem_user -d siem_db
SELECT COUNT(*) FROM events;
```

---

## What You Should See

### ELK Stack Success Signs
- ✅ Kibana loads at http://localhost:5601
- ✅ Data view `winlogbeat-*` exists
- ✅ Discover shows events
- ✅ Events are recent (last few minutes)

### Python SIEM Success Signs
- ✅ Health endpoint returns `{"status": "healthy"}`
- ✅ Collector logs show "Successfully sent X events"
- ✅ Database has events: `SELECT COUNT(*) FROM events;`
- ✅ Search API returns results

---

## Important Ports

| Service | Port | URL |
|---------|------|-----|
| Elasticsearch | 9200 | http://localhost:9200 |
| Kibana | 5601 | http://localhost:5601 |
| Ingestion API | 8000 | http://localhost:8000 |
| Query API | 8001 | http://localhost:8001 |
| PostgreSQL | 5432 | N/A (database) |

---

## Getting Help

1. **Check logs** - Most issues show in logs
2. **Read error messages** - They usually tell you what's wrong
3. **Google the error** - Someone else has had the same problem
4. **Check documentation** - See `docs/` and `python-siem/` folders
5. **Test components individually** - Isolate the problem

---

## You're Ready!

You now have a working SIEM. Next:

1. **Generate some test events:**
   - Try logging in with wrong password 10 times
   - Install a test service
   - Run PowerShell commands

2. **Search for them in your SIEM**

3. **Build your first dashboard**

4. **Set up your first alert rule**

**Happy hunting! 🔍**
