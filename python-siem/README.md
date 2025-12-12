# Custom Python-Based SIEM

A lightweight, self-built SIEM (Security Information and Event Management) system built with Python, FastAPI, and PostgreSQL.

## Why Build This?

After mastering ELK Stack, building your own SIEM teaches you:
- How log collection and storage actually works
- Database design for time-series data
- API development and authentication
- Real-time detection and alerting
- Full-stack security application development

**CV Impact:** "Built a custom SIEM from scratch with Python and PostgreSQL"

---

## Architecture

```
Windows Machine → Python Collector Agent → FastAPI Ingestion API
                                              ↓
                                        PostgreSQL DB
                                              ↓
                                        Query API ← Web Dashboard
                                              ↓
                                    Detection Engine → Alerts
```

---

## Quick Start

### 1. Set Up Database

```bash
# Install PostgreSQL
# Windows: Download from https://www.postgresql.org/download/windows/
# Linux: sudo apt install postgresql postgresql-contrib

# Create database and user
sudo -u postgres psql
CREATE DATABASE siem_db;
CREATE USER siem_user WITH PASSWORD 'siem_password';
GRANT ALL PRIVILEGES ON DATABASE siem_db TO siem_user;
\q

# Optional: Install TimescaleDB for time-series optimization
# https://docs.timescale.com/install/latest/
```

### 2. Install Python Dependencies

```bash
cd python-siem
pip install -r requirements.txt
```

### 3. Start Ingestion API

```bash
# Edit DATABASE_URL in ingestion_api.py if needed

python ingestion_api.py
# Or with uvicorn:
uvicorn ingestion_api:app --host 0.0.0.0 --port 8000 --reload
```

API will be available at: http://localhost:8000

**Swagger UI:** http://localhost:8000/docs

### 4. Start Query API

```bash
python query_api.py
# Or:
uvicorn query_api:app --host 0.0.0.0 --port 8001 --reload
```

Query API will be available at: http://localhost:8001

**Swagger UI:** http://localhost:8001/docs

### 5. Configure and Run Collector Agent (Windows)

```bash
# Edit collector_config.yaml with your API details
python collector_agent.py once  # Test run

# If successful, run continuously:
python collector_agent.py
```

---

## API Endpoints

### Ingestion API (Port 8000)

```
POST /api/v1/logs/ingest       - Ingest single event
POST /api/v1/logs/batch        - Ingest batch of events (recommended)
GET  /api/v1/stats             - Get ingestion statistics
GET  /health                   - Health check
```

**Authentication:** Send API key in `X-API-Key` header

### Query API (Port 8001)

```
GET /api/v1/search             - Search events with KQL-style queries
GET /api/v1/events/{id}        - Get specific event
GET /api/v1/aggregate          - Aggregate events by field
GET /api/v1/timeseries         - Get time series data
GET /api/v1/stats              - Get statistics
```

---

## Usage Examples

### Search for Failed Logins

```bash
curl "http://localhost:8001/api/v1/search?query=event_code:4625&page_size=10"
```

### Aggregate by Event Code

```bash
curl "http://localhost:8001/api/v1/aggregate?field=event_code&limit=10"
```

### Get Time Series (Failed Logins per Hour)

```bash
curl "http://localhost:8001/api/v1/timeseries?interval=1h&query=event_code:4625"
```

### Send Test Event

```bash
curl -X POST "http://localhost:8000/api/v1/logs/ingest" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: your-api-key-here" \
  -d '{
    "timestamp": "2024-01-15T10:30:00",
    "host_name": "TEST-PC",
    "event_channel": "Security",
    "event_code": 4625,
    "event_type": "Audit Failure",
    "message": "Failed login attempt",
    "severity": "High"
  }'
```

---

## Database Schema

```sql
-- Main events table
CREATE TABLE events (
    id BIGSERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    host_name VARCHAR(255),
    event_code INTEGER,
    event_channel VARCHAR(100),
    severity VARCHAR(20),
    message TEXT,
    event_data JSONB,
    enrichment JSONB,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Indexes for fast querying
CREATE INDEX idx_events_timestamp ON events (timestamp DESC);
CREATE INDEX idx_events_event_code ON events (event_code);
CREATE INDEX idx_events_host_name ON events (host_name);
```

---

## Next Steps

### Phase 1: Basic Setup ✓
- [x] Database setup
- [x] Ingestion API
- [x] Query API
- [x] Collector agent

### Phase 2: Detection Engine
- [ ] Create `detection_engine.py`
- [ ] Load detection rules from YAML
- [ ] Run periodic detection checks
- [ ] Generate alerts

### Phase 3: Web Dashboard
- [ ] Build React/Vue frontend
- [ ] Search interface
- [ ] Dashboard visualizations
- [ ] Alert management

### Phase 4: Advanced Features
- [ ] Threat intelligence integration
- [ ] Geolocation enrichment
- [ ] User behavior analytics
- [ ] Role-based access control

---

## Comparison: Custom SIEM vs ELK Stack

| Feature | ELK Stack | Custom Python SIEM |
|---------|-----------|-------------------|
| Setup complexity | Medium | High (you build it) |
| Resource usage | High (Java/JVM) | Low (Python) |
| Scalability | Excellent | Good (requires work) |
| Customization | Limited to config | Full control |
| Learning value | Medium | Very High |
| Community support | Excellent | You're on your own |
| Cost | Free (OSS) | Free |
| CV impact | Good | Excellent (shows initiative) |

---

## Performance Tips

1. **Use TimescaleDB** for automatic time-based partitioning
2. **Batch inserts** instead of single events
3. **Add indexes** on frequently queried fields
4. **Implement data retention** policy (delete old events)
5. **Use connection pooling** for database
6. **Cache frequent queries** with Redis

---

## Security Considerations

1. **API Authentication:**
   - Current: Simple API keys
   - Production: Use JWT tokens + OAuth2

2. **Database Security:**
   - Use strong passwords
   - Enable SSL/TLS connections
   - Restrict network access

3. **Input Validation:**
   - All inputs validated with Pydantic
   - SQL injection protected by SQLAlchemy ORM

4. **Rate Limiting:**
   - Add rate limiting to APIs
   - Prevent DoS attacks

---

## Deployment

### Using Docker

```yaml
# docker-compose.yml for full stack
version: '3.8'

services:
  postgres:
    image: timescale/timescaledb:latest-pg15
    environment:
      POSTGRES_DB: siem_db
      POSTGRES_USER: siem_user
      POSTGRES_PASSWORD: siem_password
    ports:
      - "5432:5432"
    volumes:
      - postgres_data:/var/lib/postgresql/data

  ingestion-api:
    build: .
    command: uvicorn ingestion_api:app --host 0.0.0.0 --port 8000
    ports:
      - "8000:8000"
    depends_on:
      - postgres
    environment:
      DATABASE_URL: postgresql://siem_user:siem_password@postgres:5432/siem_db

  query-api:
    build: .
    command: uvicorn query_api:app --host 0.0.0.0 --port 8001
    ports:
      - "8001:8001"
    depends_on:
      - postgres
    environment:
      DATABASE_URL: postgresql://siem_user:siem_password@postgres:5432/siem_db

volumes:
  postgres_data:
```

---

## Troubleshooting

### Collector can't connect to API
- Check API is running: `curl http://localhost:8000/health`
- Verify API key in config
- Check firewall rules

### No events in database
- Check ingestion API logs
- Verify database connection
- Check collector agent logs: `collector_agent.log`

### Slow queries
- Add indexes on queried fields
- Use TimescaleDB for time-series optimization
- Reduce time range in queries

---

## Resources

- **Architecture Guide:** See `ARCHITECTURE.md`
- **FastAPI Docs:** https://fastapi.tiangolo.com/
- **SQLAlchemy:** https://www.sqlalchemy.org/
- **TimescaleDB:** https://docs.timescale.com/
- **Windows Event IDs:** https://www.ultimatewindowssecurity.com/

---

## For Your CV

**Example Bullet Points:**

"Designed and implemented a custom SIEM system using Python, FastAPI, and PostgreSQL with TimescaleDB, capable of ingesting and analyzing 1000+ events per second with sub-second query performance."

"Built log collection agents, RESTful APIs for data ingestion and querying, custom detection engine with rule-based alerting, and web-based dashboard for security monitoring."

"Architected scalable time-series database schema with optimized indexing, reducing query time by 90% for common security event searches."

---

## Contributing

This is your personal project - customize it however you want! Some ideas:

- Add more enrichment sources (threat intel, geolocation)
- Implement machine learning for anomaly detection
- Add Slack/Discord webhook alerts
- Build mobile app for alerts
- Add graph-based relationship analysis
- Implement SOAR (Security Orchestration and Response) capabilities

---

## License

This is your project - do whatever you want with it!

---

Built with ❤️ for learning and cybersecurity
