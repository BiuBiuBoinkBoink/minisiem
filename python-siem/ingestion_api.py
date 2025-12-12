"""
Log Ingestion API
FastAPI service that receives logs from collectors and stores them in the database.

Requirements:
    pip install fastapi uvicorn sqlalchemy psycopg2-binary pydantic

Usage:
    uvicorn ingestion_api:app --host 0.0.0.0 --port 8000 --reload
"""

from fastapi import FastAPI, HTTPException, Depends, Header, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, validator
from typing import List, Optional, Dict, Any
from datetime import datetime
import logging
from sqlalchemy import create_engine, Column, BigInteger, String, Integer, DateTime, Text, JSON
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from contextlib import contextmanager

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Database setup
DATABASE_URL = "postgresql://siem_user:siem_password@localhost:5432/siem_db"
# For local testing with SQLite:
# DATABASE_URL = "sqlite:///./siem.db"

engine = create_engine(DATABASE_URL, echo=False)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# FastAPI app
app = FastAPI(
    title="Mini-SIEM Ingestion API",
    description="API for ingesting security logs",
    version="1.0.0"
)

# CORS middleware (adjust origins for production)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify exact origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Simple API key authentication (replace with JWT in production)
API_KEYS = {
    "your-api-key-here": "windows-collector",
    "test-key-123": "test-collector"
}


# ==================== Database Models ====================

class Event(Base):
    """Event log database model"""
    __tablename__ = "events"

    id = Column(BigInteger, primary_key=True, index=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    host_name = Column(String(255), index=True)
    event_code = Column(Integer, index=True)
    event_channel = Column(String(100), index=True)
    event_type = Column(String(50))
    severity = Column(String(20), index=True)
    source_name = Column(String(255))
    message = Column(Text)
    computer = Column(String(255))
    record_number = Column(BigInteger)
    event_data = Column(JSON)  # Store additional event parameters
    enrichment = Column(JSON)  # Store enriched data (geolocation, threat intel)
    created_at = Column(DateTime, default=datetime.utcnow)


# Create tables
Base.metadata.create_all(bind=engine)


# ==================== Pydantic Models ====================

class EventCreate(BaseModel):
    """Schema for creating an event"""
    timestamp: str
    host_name: str
    event_channel: str
    event_code: int
    event_type: str
    source_name: Optional[str] = None
    message: str
    severity: Optional[str] = "Low"
    computer: Optional[str] = None
    record_number: Optional[int] = None
    event_data: Optional[Dict[str, Any]] = {}

    @validator('timestamp')
    def parse_timestamp(cls, v):
        """Validate and parse timestamp"""
        try:
            # Try to parse ISO format
            return datetime.fromisoformat(v.replace('Z', '+00:00'))
        except ValueError:
            raise ValueError('timestamp must be in ISO format')

    class Config:
        schema_extra = {
            "example": {
                "timestamp": "2024-01-15T10:30:00",
                "host_name": "DESKTOP-ABC123",
                "event_channel": "Security",
                "event_code": 4625,
                "event_type": "Audit Failure",
                "source_name": "Microsoft-Windows-Security-Auditing",
                "message": "An account failed to log on",
                "severity": "High",
                "computer": "DESKTOP-ABC123",
                "record_number": 123456,
                "event_data": {
                    "TargetUserName": "admin",
                    "IpAddress": "192.168.1.100"
                }
            }
        }


class BatchIngest(BaseModel):
    """Schema for batch event ingestion"""
    events: List[EventCreate]
    source: Optional[str] = "unknown"
    collector_version: Optional[str] = "unknown"


class IngestResponse(BaseModel):
    """Response for ingestion endpoint"""
    success: bool
    events_received: int
    events_stored: int
    message: str


class HealthResponse(BaseModel):
    """Health check response"""
    status: str
    timestamp: str
    database: str


# ==================== Dependencies ====================

def get_db() -> Session:
    """Dependency to get database session"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def verify_api_key(x_api_key: str = Header(...)) -> str:
    """Verify API key from header"""
    if x_api_key not in API_KEYS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key"
        )
    return API_KEYS[x_api_key]


# ==================== Enrichment Functions ====================

def enrich_event(event_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Enrich event with additional data
    - Geolocation lookup for IPs
    - Threat intelligence checks
    - User/host metadata
    """
    enrichment = {}

    # Example: Extract source IP and add metadata
    if 'event_data' in event_data and event_data['event_data']:
        ip_address = event_data['event_data'].get('IpAddress') or \
                    event_data['event_data'].get('param19')  # Some events have IP in param19

        if ip_address and ip_address != '-':
            # In production, use real geolocation API (MaxMind, ipapi.co, etc.)
            enrichment['source_ip'] = ip_address
            enrichment['geolocation'] = {
                'country': 'Unknown',  # Would be from geo lookup
                'city': 'Unknown'
            }
            # Check threat intelligence (would query threat feed)
            enrichment['threat_intel'] = {
                'is_malicious': False,
                'reputation_score': 0
            }

    # Add processing timestamp
    enrichment['processed_at'] = datetime.utcnow().isoformat()

    return enrichment


# ==================== API Endpoints ====================

@app.get("/", response_model=Dict[str, str])
async def root():
    """Root endpoint"""
    return {
        "service": "Mini-SIEM Ingestion API",
        "version": "1.0.0",
        "status": "running"
    }


@app.get("/health", response_model=HealthResponse)
async def health_check(db: Session = Depends(get_db)):
    """Health check endpoint"""
    try:
        # Test database connection
        db.execute("SELECT 1")
        db_status = "connected"
    except Exception as e:
        logger.error(f"Database health check failed: {str(e)}")
        db_status = "disconnected"

    return HealthResponse(
        status="healthy" if db_status == "connected" else "unhealthy",
        timestamp=datetime.utcnow().isoformat(),
        database=db_status
    )


@app.post("/api/v1/logs/ingest", response_model=IngestResponse)
async def ingest_single_event(
    event: EventCreate,
    db: Session = Depends(get_db),
    source: str = Depends(verify_api_key)
):
    """
    Ingest a single event

    Requires API key in X-API-Key header.
    """
    try:
        # Enrich event
        enrichment = enrich_event(event.dict())

        # Create database event
        db_event = Event(
            timestamp=event.timestamp if isinstance(event.timestamp, datetime) else datetime.fromisoformat(event.timestamp),
            host_name=event.host_name,
            event_code=event.event_code,
            event_channel=event.event_channel,
            event_type=event.event_type,
            severity=event.severity,
            source_name=event.source_name,
            message=event.message,
            computer=event.computer,
            record_number=event.record_number,
            event_data=event.event_data,
            enrichment=enrichment
        )

        db.add(db_event)
        db.commit()
        db.refresh(db_event)

        logger.info(f"Stored event {db_event.id} from {source}")

        return IngestResponse(
            success=True,
            events_received=1,
            events_stored=1,
            message="Event ingested successfully"
        )

    except Exception as e:
        logger.error(f"Error ingesting event: {str(e)}")
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to ingest event: {str(e)}"
        )


@app.post("/api/v1/logs/batch", response_model=IngestResponse)
async def ingest_batch_events(
    batch: BatchIngest,
    db: Session = Depends(get_db),
    source: str = Depends(verify_api_key)
):
    """
    Ingest multiple events in a batch

    Requires API key in X-API-Key header.
    More efficient than single event ingestion.
    """
    events_stored = 0

    try:
        for event in batch.events:
            try:
                # Enrich event
                enrichment = enrich_event(event.dict())

                # Create database event
                db_event = Event(
                    timestamp=event.timestamp if isinstance(event.timestamp, datetime) else datetime.fromisoformat(event.timestamp),
                    host_name=event.host_name,
                    event_code=event.event_code,
                    event_channel=event.event_channel,
                    event_type=event.event_type,
                    severity=event.severity,
                    source_name=event.source_name,
                    message=event.message,
                    computer=event.computer,
                    record_number=event.record_number,
                    event_data=event.event_data,
                    enrichment=enrichment
                )

                db.add(db_event)
                events_stored += 1

            except Exception as e:
                logger.error(f"Error processing event in batch: {str(e)}")
                continue

        # Commit all events
        db.commit()

        logger.info(f"Stored {events_stored}/{len(batch.events)} events from {source} (collector: {batch.source})")

        return IngestResponse(
            success=True,
            events_received=len(batch.events),
            events_stored=events_stored,
            message=f"Batch ingestion completed: {events_stored}/{len(batch.events)} events stored"
        )

    except Exception as e:
        logger.error(f"Error ingesting batch: {str(e)}")
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to ingest batch: {str(e)}"
        )


@app.get("/api/v1/stats", response_model=Dict[str, Any])
async def get_stats(
    db: Session = Depends(get_db),
    source: str = Depends(verify_api_key)
):
    """Get basic statistics about stored events"""
    try:
        from sqlalchemy import func

        total_events = db.query(func.count(Event.id)).scalar()

        # Events by severity
        severity_counts = db.query(
            Event.severity,
            func.count(Event.id)
        ).group_by(Event.severity).all()

        # Events by channel
        channel_counts = db.query(
            Event.event_channel,
            func.count(Event.id)
        ).group_by(Event.event_channel).limit(10).all()

        # Recent events count (last 24 hours)
        recent_events = db.query(func.count(Event.id)).filter(
            Event.timestamp >= datetime.utcnow().replace(hour=0, minute=0, second=0)
        ).scalar()

        return {
            "total_events": total_events,
            "events_today": recent_events,
            "by_severity": dict(severity_counts),
            "by_channel": dict(channel_counts)
        }

    except Exception as e:
        logger.error(f"Error getting stats: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to get statistics: {str(e)}"
        )


if __name__ == "__main__":
    import uvicorn

    logger.info("Starting Mini-SIEM Ingestion API")
    uvicorn.run(app, host="0.0.0.0", port=8000)
