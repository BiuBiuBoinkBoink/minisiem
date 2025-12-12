# Custom Python-Based SIEM Architecture

## Why Build a Custom SIEM?

After mastering the Elastic Stack (ELK), building your own SIEM from scratch teaches you:

1. **How SIEMs actually work** under the hood
2. **Database design** for log storage and indexing
3. **API development** for log ingestion and querying
4. **Real-time processing** and alerting
5. **Full-stack development** (backend + frontend)

**CV Impact:** Shows you can build complex systems, not just use existing tools.

---

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Custom Python SIEM                       │
└─────────────────────────────────────────────────────────────┘

┌──────────────┐         ┌──────────────────────────────┐
│   Windows    │         │   Log Collector Service      │
│   Machines   │────────▶│   (Python Agent)             │
│              │   HTTP  │   - Collects Windows Events  │
└──────────────┘         │   - Sends to API             │
                         └──────────────┬───────────────┘
                                        │
                                        ▼
                         ┌──────────────────────────────┐
                         │   FastAPI Ingestion Service  │
                         │   - Receives logs            │
                         │   - Validates data           │
                         │   - Enriches (geolocation)   │
                         └──────────────┬───────────────┘
                                        │
                                        ▼
                         ┌──────────────────────────────┐
                         │   Storage Layer              │
                         │   - PostgreSQL (structured)  │
                         │   - Time-series optimization │
                         │   - Full-text search         │
                         └──────────────┬───────────────┘
                                        │
                        ┌───────────────┴───────────────┐
                        │                               │
                        ▼                               ▼
         ┌──────────────────────────┐   ┌──────────────────────────┐
         │   Detection Engine       │   │   Query API              │
         │   (Background Worker)    │   │   (FastAPI)              │
         │   - Runs detection rules │   │   - Search logs          │
         │   - Generates alerts     │   │   - Aggregations         │
         └──────────────┬───────────┘   └─────────────┬────────────┘
                        │                             │
                        ▼                             ▼
         ┌──────────────────────────┐   ┌──────────────────────────┐
         │   Alert Handler          │   │   Web Dashboard          │
         │   - Email                │   │   (React or Vue)         │
         │   - Webhook              │   │   - Search interface     │
         │   - Ticket creation      │   │   - Dashboards           │
         └──────────────────────────┘   │   - Alerts               │
                                        └──────────────────────────┘
```

---

## Component Breakdown

### 1. Log Collector Service (Python Agent)

**Purpose:** Runs on Windows machines, collects event logs, sends to central SIEM.

**Technology:**
- Python 3.11+
- `pywin32` library for Windows Event Log access
- `requests` library for HTTP API calls
- Runs as Windows Service

**Features:**
- Read Windows Event Logs (Security, System, Application)
- Buffer logs locally if network unavailable
- Compress data before sending
- Configurable collection frequency

**File:** `collector_agent.py`

---

### 2. Log Ingestion API (FastAPI)

**Purpose:** Receives logs from collectors, validates, enriches, stores.

**Technology:**
- FastAPI (modern Python web framework)
- Pydantic for data validation
- SQLAlchemy for database ORM
- Async/await for high performance

**Endpoints:**
- `POST /api/v1/logs/ingest` - Receive logs
- `POST /api/v1/logs/batch` - Receive batch of logs
- `GET /api/v1/health` - Health check

**Features:**
- Rate limiting (prevent abuse)
- Authentication (API keys)
- Data validation
- Enrichment:
  - Geolocation lookup for IPs
  - User/host metadata
  - Threat intelligence checks

**File:** `ingestion_api.py`

---

### 3. Storage Layer (PostgreSQL + TimescaleDB)

**Purpose:** Store logs efficiently with fast querying.

**Technology:**
- PostgreSQL (main database)
- TimescaleDB extension (time-series optimization)
- Full-text search capabilities

**Schema Design:**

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
    user_name VARCHAR(255),
    source_ip INET,
    process_name VARCHAR(500),
    raw_data JSONB,  -- Store full event as JSON
    enrichment JSONB  -- Geolocation, threat intel, etc.
);

-- Convert to TimescaleDB hypertable for time-series optimization
SELECT create_hypertable('events', 'timestamp');

-- Indexes for fast querying
CREATE INDEX idx_events_timestamp ON events (timestamp DESC);
CREATE INDEX idx_events_event_code ON events (event_code);
CREATE INDEX idx_events_host_name ON events (host_name);
CREATE INDEX idx_events_source_ip ON events (source_ip);
CREATE INDEX idx_events_user_name ON events (user_name);

-- Full-text search index
CREATE INDEX idx_events_message_fts ON events USING GIN (to_tsvector('english', message));

-- Alerts table
CREATE TABLE alerts (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    rule_name VARCHAR(255),
    severity VARCHAR(20),
    description TEXT,
    event_ids BIGINT[],  -- Related event IDs
    acknowledged BOOLEAN DEFAULT FALSE,
    acknowledged_by VARCHAR(255),
    acknowledged_at TIMESTAMPTZ
);
```

**Why TimescaleDB?**
- Automatic partitioning by time
- Fast aggregations over time ranges
- Efficient data retention policies

---

### 4. Detection Engine (Background Worker)

**Purpose:** Continuously analyze logs, detect threats, generate alerts.

**Technology:**
- Python background worker (APScheduler or Celery)
- Detection rules in Python or YAML
- Real-time and periodic checks

**Detection Rule Format (YAML):**

```yaml
name: "Brute Force Detection"
severity: "HIGH"
description: "Detects multiple failed login attempts from same IP"
query:
  event_code: 4625
  time_window: "5 minutes"
  group_by: "source_ip"
  threshold: 10
actions:
  - type: "email"
    recipients: ["security@company.com"]
  - type: "webhook"
    url: "https://incident-system.com/api/alerts"
```

**Detection Process:**

1. Load detection rules from YAML files
2. Execute queries against database at intervals
3. Check if thresholds met
4. Generate alert if detected
5. Execute actions (email, webhook, etc.)
6. Deduplicate (don't re-alert for same issue)

**File:** `detection_engine.py`

---

### 5. Query API (FastAPI)

**Purpose:** Provide search and analytics interface for frontend.

**Endpoints:**

```python
# Search logs
GET /api/v1/logs/search
    ?query=event_code:4625
    &start_time=2024-01-01T00:00:00Z
    &end_time=2024-01-01T23:59:59Z
    &limit=100

# Aggregations
GET /api/v1/logs/aggregate
    ?field=event_code
    &query=host_name:SERVER01
    &start_time=...

# Time series data
GET /api/v1/logs/timeseries
    ?interval=1hour
    &query=...

# Get specific event
GET /api/v1/logs/{event_id}

# Alerts
GET /api/v1/alerts
POST /api/v1/alerts/{alert_id}/acknowledge
```

**File:** `query_api.py`

---

### 6. Web Dashboard (Frontend)

**Purpose:** User interface for searching logs, viewing dashboards, managing alerts.

**Technology:**
- React or Vue.js
- Chart.js or Recharts for visualizations
- Tailwind CSS for styling

**Pages:**

1. **Search Page**
   - Query builder (like Kibana Discover)
   - Results table
   - Export to CSV

2. **Dashboard Page**
   - Pre-built security dashboards
   - Custom dashboard builder
   - Real-time updates

3. **Alerts Page**
   - Active alerts
   - Alert history
   - Acknowledge alerts

4. **Settings Page**
   - Detection rules management
   - User management
   - System configuration

**File:** `frontend/` directory

---

## Technology Stack Summary

### Backend
- **Language:** Python 3.11+
- **Web Framework:** FastAPI
- **Database:** PostgreSQL + TimescaleDB
- **ORM:** SQLAlchemy
- **Background Jobs:** APScheduler or Celery
- **Validation:** Pydantic
- **Authentication:** JWT tokens

### Frontend
- **Framework:** React or Vue.js
- **State Management:** Redux or Vuex
- **Charts:** Chart.js or Recharts
- **Styling:** Tailwind CSS
- **HTTP Client:** Axios

### Infrastructure
- **Containerization:** Docker + Docker Compose
- **Reverse Proxy:** Nginx
- **Message Queue:** Redis (for Celery)

---

## Implementation Phases

### Phase 1: Basic Log Collection & Storage (Week 1-2)

**Goal:** Get logs from Windows to database

**Tasks:**
1. Set up PostgreSQL + TimescaleDB
2. Create database schema
3. Build basic ingestion API
4. Build simple collector agent
5. Test end-to-end log flow

**Deliverable:** Logs flowing from Windows to database

---

### Phase 2: Query API & Simple Frontend (Week 3-4)

**Goal:** Search and view logs

**Tasks:**
1. Build query API with search functionality
2. Create simple web UI for searching
3. Add pagination and filtering
4. Display results in table

**Deliverable:** Working search interface

---

### Phase 3: Detection Engine (Week 5-6)

**Goal:** Detect threats and generate alerts

**Tasks:**
1. Design detection rule format (YAML)
2. Build rule parser
3. Implement detection logic
4. Create alerts table
5. Add email alerting

**Deliverable:** Automated threat detection

---

### Phase 4: Dashboard & Visualizations (Week 7-8)

**Goal:** Security dashboards

**Tasks:**
1. Add aggregation queries to API
2. Build dashboard components
3. Create pre-built security dashboards
4. Add real-time updates (WebSocket or polling)

**Deliverable:** SOC-style dashboard

---

### Phase 5: Advanced Features (Week 9+)

**Tasks:**
- Threat intelligence integration
- User behavior analytics
- Custom alert actions (Slack, tickets)
- Role-based access control
- Multi-tenancy support
- Machine learning anomaly detection

---

## Advantages of Custom SIEM

### Compared to ELK Stack:

**Pros:**
- **Lighter weight:** No JVM, less memory usage
- **Simpler to understand:** You control everything
- **Fully customizable:** Add any feature you want
- **Great learning:** Deep understanding of SIEM internals
- **PostgreSQL familiarity:** More common than Elasticsearch

**Cons:**
- **Less scalable** (initially)
- **No community dashboards/plugins**
- **You maintain everything**
- **Takes time to build**

---

## Scaling Considerations

### Single Server (< 100 events/sec)
- One server running everything
- PostgreSQL + TimescaleDB
- Good for home lab or small company

### Multi-Server (100-1000 events/sec)
- Separate database server
- Load-balanced API servers
- Background worker pool
- Redis for job queue

### Distributed (1000+ events/sec)
- Database read replicas
- Sharding (partition by time)
- Message queue (Kafka or RabbitMQ)
- Distributed caching (Redis cluster)
- Microservices architecture

---

## File Structure

```
python-siem/
├── backend/
│   ├── collector/
│   │   ├── collector_agent.py       # Windows agent
│   │   └── config.yaml
│   ├── api/
│   │   ├── ingestion_api.py         # Log ingestion
│   │   ├── query_api.py             # Search API
│   │   └── models.py                # Database models
│   ├── detection/
│   │   ├── detection_engine.py      # Detection logic
│   │   ├── rules/                   # Detection rules (YAML)
│   │   │   ├── brute_force.yaml
│   │   │   ├── privilege_escalation.yaml
│   │   │   └── ...
│   │   └── alert_handler.py         # Alert actions
│   ├── database/
│   │   ├── schema.sql               # Database schema
│   │   └── migrations/
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── pages/
│   │   └── App.js
│   └── package.json
├── docker-compose.yml
└── README.md
```

---

## Next Steps

1. **Start with collector agent:**
   - Build Python script to read Windows Event Logs
   - Test sending to mock API

2. **Set up database:**
   - Install PostgreSQL + TimescaleDB
   - Create schema
   - Test inserting logs

3. **Build ingestion API:**
   - FastAPI endpoint to receive logs
   - Validate and store in database

4. **Build query API:**
   - Search endpoint
   - Test with Postman

5. **Simple frontend:**
   - Basic React app
   - Search box + results table

6. **Detection engine:**
   - One simple rule (brute force)
   - Generate test alert

**See the code samples in this directory to get started!**

---

## For Your CV

"Designed and developed a custom SIEM (Security Information and Event Management) system using Python, FastAPI, PostgreSQL with TimescaleDB for time-series optimization. Implemented log collection agents, real-time detection engine with custom rule engine, RESTful APIs, and a React-based dashboard for security monitoring and incident response. Handled X events per second with Y retention period."

---

## Learning Resources

### Python
- FastAPI docs: https://fastapi.tiangolo.com/
- SQLAlchemy: https://www.sqlalchemy.org/

### Database
- PostgreSQL: https://www.postgresql.org/docs/
- TimescaleDB: https://docs.timescale.com/

### Frontend
- React: https://react.dev/
- Chart.js: https://www.chartjs.org/

### Security
- OWASP Top 10: https://owasp.org/www-project-top-ten/
- MITRE ATT&CK: https://attack.mitre.org/
