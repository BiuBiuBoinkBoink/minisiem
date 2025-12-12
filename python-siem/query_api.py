"""
Query API
FastAPI service for searching and analyzing logs.

Requirements:
    pip install fastapi uvicorn sqlalchemy psycopg2-binary pydantic

Usage:
    uvicorn query_api:app --host 0.0.0.0 --port 8001 --reload
"""

from fastapi import FastAPI, HTTPException, Depends, Query, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
from datetime import datetime, timedelta
from sqlalchemy import create_engine, func, desc, and_, or_
from sqlalchemy.orm import sessionmaker, Session
import logging

# Import from ingestion_api (or define separately)
from ingestion_api import Event, Base

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Database setup
DATABASE_URL = "postgresql://siem_user:siem_password@localhost:5432/siem_db"
# DATABASE_URL = "sqlite:///./siem.db"  # For local testing

engine = create_engine(DATABASE_URL, echo=False)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# FastAPI app
app = FastAPI(
    title="Mini-SIEM Query API",
    description="API for searching and analyzing security logs",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ==================== Pydantic Models ====================

class EventResponse(BaseModel):
    """Response model for event"""
    id: int
    timestamp: datetime
    host_name: str
    event_code: int
    event_channel: str
    event_type: str
    severity: str
    message: str
    source_name: Optional[str]
    event_data: Optional[Dict[str, Any]]

    class Config:
        from_attributes = True


class SearchResponse(BaseModel):
    """Response for search query"""
    total: int
    events: List[EventResponse]
    page: int
    page_size: int


class AggregationResult(BaseModel):
    """Result for aggregation query"""
    field: str
    value: str
    count: int


class TimeSeriesPoint(BaseModel):
    """Data point for time series"""
    timestamp: datetime
    count: int


class TimeSeriesResponse(BaseModel):
    """Response for time series query"""
    interval: str
    data: List[TimeSeriesPoint]


# ==================== Dependencies ====================

def get_db() -> Session:
    """Dependency to get database session"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ==================== Helper Functions ====================

def parse_kql_simple(query: str) -> List:
    """
    Simple KQL parser for basic queries
    Supports: field:value, AND, OR, NOT

    Example: "event_code:4625 AND host_name:SERVER01"
    """
    filters = []

    if not query or query.strip() == "":
        return filters

    # Very simple parser - in production, use a proper parser
    # This is just for demonstration

    # Split by AND/OR (case insensitive)
    # For simplicity, we'll just handle field:value for now

    terms = query.split()

    for term in terms:
        if term.upper() in ['AND', 'OR', 'NOT']:
            continue

        if ':' in term:
            field, value = term.split(':', 1)
            field = field.strip()
            value = value.strip().strip('"')

            # Map to database column
            if hasattr(Event, field):
                filters.append((field, value))

    return filters


def build_query_filters(db_query, filters: List, operator='AND'):
    """Build SQLAlchemy filters from parsed KQL"""
    conditions = []

    for field, value in filters:
        column = getattr(Event, field, None)
        if column is not None:
            # Handle wildcards
            if '*' in value:
                pattern = value.replace('*', '%')
                conditions.append(column.like(pattern))
            else:
                # Try to convert to int if it's a number field
                if field in ['event_code', 'id', 'record_number']:
                    try:
                        value = int(value)
                    except ValueError:
                        pass
                conditions.append(column == value)

    if conditions:
        if operator == 'AND':
            return db_query.filter(and_(*conditions))
        else:
            return db_query.filter(or_(*conditions))

    return db_query


# ==================== API Endpoints ====================

@app.get("/", response_model=Dict[str, str])
async def root():
    """Root endpoint"""
    return {
        "service": "Mini-SIEM Query API",
        "version": "1.0.0",
        "status": "running"
    }


@app.get("/api/v1/search", response_model=SearchResponse)
async def search_events(
    query: Optional[str] = Query(None, description="KQL-style query (e.g., 'event_code:4625')"),
    start_time: Optional[datetime] = Query(None, description="Start time (ISO format)"),
    end_time: Optional[datetime] = Query(None, description="End time (ISO format)"),
    page: int = Query(1, ge=1, description="Page number"),
    page_size: int = Query(100, ge=1, le=1000, description="Results per page"),
    sort_by: str = Query("timestamp", description="Field to sort by"),
    sort_order: str = Query("desc", description="Sort order (asc/desc)"),
    db: Session = Depends(get_db)
):
    """
    Search events with KQL-style queries

    Examples:
    - /api/v1/search?query=event_code:4625
    - /api/v1/search?query=host_name:SERVER01&start_time=2024-01-01T00:00:00
    """
    try:
        # Base query
        db_query = db.query(Event)

        # Apply time filters
        if start_time:
            db_query = db_query.filter(Event.timestamp >= start_time)
        else:
            # Default: last 24 hours
            db_query = db_query.filter(Event.timestamp >= datetime.utcnow() - timedelta(days=1))

        if end_time:
            db_query = db_query.filter(Event.timestamp <= end_time)

        # Apply KQL query
        if query:
            filters = parse_kql_simple(query)
            db_query = build_query_filters(db_query, filters)

        # Get total count
        total = db_query.count()

        # Apply sorting
        sort_column = getattr(Event, sort_by, Event.timestamp)
        if sort_order.lower() == 'desc':
            db_query = db_query.order_by(desc(sort_column))
        else:
            db_query = db_query.order_by(sort_column)

        # Apply pagination
        offset = (page - 1) * page_size
        db_query = db_query.offset(offset).limit(page_size)

        # Execute query
        events = db_query.all()

        return SearchResponse(
            total=total,
            events=events,
            page=page,
            page_size=page_size
        )

    except Exception as e:
        logger.error(f"Error searching events: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Search failed: {str(e)}"
        )


@app.get("/api/v1/events/{event_id}", response_model=EventResponse)
async def get_event(
    event_id: int,
    db: Session = Depends(get_db)
):
    """Get a specific event by ID"""
    event = db.query(Event).filter(Event.id == event_id).first()

    if not event:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Event {event_id} not found"
        )

    return event


@app.get("/api/v1/aggregate", response_model=List[AggregationResult])
async def aggregate_events(
    field: str = Query(..., description="Field to aggregate (e.g., 'event_code', 'host_name')"),
    query: Optional[str] = Query(None, description="KQL-style query filter"),
    start_time: Optional[datetime] = Query(None, description="Start time"),
    end_time: Optional[datetime] = Query(None, description="End time"),
    limit: int = Query(10, ge=1, le=100, description="Number of results"),
    db: Session = Depends(get_db)
):
    """
    Aggregate events by field

    Examples:
    - /api/v1/aggregate?field=event_code
    - /api/v1/aggregate?field=host_name&query=event_code:4625
    """
    try:
        # Validate field
        if not hasattr(Event, field):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid field: {field}"
            )

        # Base query
        column = getattr(Event, field)
        db_query = db.query(
            column.label('value'),
            func.count(Event.id).label('count')
        )

        # Apply time filters
        if start_time:
            db_query = db_query.filter(Event.timestamp >= start_time)
        else:
            db_query = db_query.filter(Event.timestamp >= datetime.utcnow() - timedelta(days=1))

        if end_time:
            db_query = db_query.filter(Event.timestamp <= end_time)

        # Apply KQL query
        if query:
            filters = parse_kql_simple(query)
            # This is a bit tricky with group by, simplified for now
            for f, v in filters:
                if hasattr(Event, f) and f != field:
                    col = getattr(Event, f)
                    if '*' in v:
                        db_query = db_query.filter(col.like(v.replace('*', '%')))
                    else:
                        db_query = db_query.filter(col == v)

        # Group and order
        db_query = db_query.group_by(column).order_by(desc('count')).limit(limit)

        # Execute
        results = db_query.all()

        return [
            AggregationResult(
                field=field,
                value=str(r.value),
                count=r.count
            )
            for r in results
        ]

    except Exception as e:
        logger.error(f"Error aggregating events: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Aggregation failed: {str(e)}"
        )


@app.get("/api/v1/timeseries", response_model=TimeSeriesResponse)
async def timeseries_events(
    interval: str = Query("1h", description="Time interval (1h, 15m, 1d)"),
    query: Optional[str] = Query(None, description="KQL-style query filter"),
    start_time: Optional[datetime] = Query(None, description="Start time"),
    end_time: Optional[datetime] = Query(None, description="End time"),
    db: Session = Depends(get_db)
):
    """
    Get time series data

    Examples:
    - /api/v1/timeseries?interval=1h
    - /api/v1/timeseries?interval=15m&query=event_code:4625
    """
    try:
        # Parse interval (simplified)
        interval_map = {
            '1m': '1 minute',
            '5m': '5 minutes',
            '15m': '15 minutes',
            '1h': '1 hour',
            '1d': '1 day'
        }

        if interval not in interval_map:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid interval: {interval}. Use: {list(interval_map.keys())}"
            )

        # PostgreSQL-specific time_bucket (requires TimescaleDB)
        # For SQLite, we'd need a different approach

        # This is a simplified version - in production, use TimescaleDB's time_bucket
        # For now, we'll use date_trunc

        from sqlalchemy import text

        # Base query
        db_query = db.query(
            func.date_trunc(text(f"'{interval_map[interval]}'"), Event.timestamp).label('bucket'),
            func.count(Event.id).label('count')
        )

        # Apply time filters
        if start_time:
            db_query = db_query.filter(Event.timestamp >= start_time)
        else:
            db_query = db_query.filter(Event.timestamp >= datetime.utcnow() - timedelta(days=1))

        if end_time:
            db_query = db_query.filter(Event.timestamp <= end_time)

        # Apply KQL query
        if query:
            filters = parse_kql_simple(query)
            db_query = build_query_filters(db_query, filters)

        # Group and order
        db_query = db_query.group_by('bucket').order_by('bucket')

        # Execute
        results = db_query.all()

        return TimeSeriesResponse(
            interval=interval,
            data=[
                TimeSeriesPoint(timestamp=r.bucket, count=r.count)
                for r in results
            ]
        )

    except Exception as e:
        logger.error(f"Error getting timeseries: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Timeseries query failed: {str(e)}"
        )


@app.get("/api/v1/stats", response_model=Dict[str, Any])
async def get_statistics(db: Session = Depends(get_db)):
    """Get overall statistics"""
    try:
        # Total events
        total = db.query(func.count(Event.id)).scalar()

        # Events today
        today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
        today_count = db.query(func.count(Event.id)).filter(
            Event.timestamp >= today_start
        ).scalar()

        # By severity
        severity_stats = db.query(
            Event.severity,
            func.count(Event.id)
        ).group_by(Event.severity).all()

        # By channel
        channel_stats = db.query(
            Event.event_channel,
            func.count(Event.id)
        ).group_by(Event.event_channel).order_by(desc(func.count(Event.id))).limit(10).all()

        # Top event codes
        top_events = db.query(
            Event.event_code,
            func.count(Event.id)
        ).group_by(Event.event_code).order_by(desc(func.count(Event.id))).limit(10).all()

        return {
            "total_events": total,
            "events_today": today_count,
            "by_severity": {s: c for s, c in severity_stats},
            "by_channel": {ch: c for ch, c in channel_stats},
            "top_event_codes": {code: c for code, c in top_events}
        }

    except Exception as e:
        logger.error(f"Error getting statistics: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to get statistics: {str(e)}"
        )


if __name__ == "__main__":
    import uvicorn

    logger.info("Starting Mini-SIEM Query API")
    uvicorn.run(app, host="0.0.0.0", port=8001)
