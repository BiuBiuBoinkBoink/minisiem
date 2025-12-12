"""
Windows Event Log Collector Agent
Collects Windows Event Logs and sends them to the SIEM ingestion API.

Requirements:
    pip install pywin32 requests pyyaml

Usage:
    python collector_agent.py

To install as Windows Service (requires admin):
    python collector_agent.py install
    python collector_agent.py start
"""

import win32evtlog
import win32evtlogutil
import win32con
import time
import requests
import json
import socket
from datetime import datetime
from typing import List, Dict, Any
import logging
from pathlib import Path
import yaml

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('collector_agent.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class EventLogCollector:
    """Collects Windows Event Logs and sends to SIEM API"""

    def __init__(self, config_path: str = "collector_config.yaml"):
        """Initialize the collector with configuration"""
        self.config = self._load_config(config_path)
        self.hostname = socket.gethostname()
        self.api_url = self.config['api']['url']
        self.api_key = self.config['api']['api_key']
        self.batch_size = self.config['collection']['batch_size']
        self.collection_interval = self.config['collection']['interval_seconds']

        # Track last event read for each log
        self.last_event_ids = {}

    def _load_config(self, config_path: str) -> Dict:
        """Load configuration from YAML file"""
        if not Path(config_path).exists():
            logger.warning(f"Config file {config_path} not found, using defaults")
            return self._default_config()

        with open(config_path, 'r') as f:
            return yaml.safe_load(f)

    def _default_config(self) -> Dict:
        """Return default configuration"""
        return {
            'api': {
                'url': 'http://localhost:8000/api/v1/logs/batch',
                'api_key': 'your-api-key-here'
            },
            'collection': {
                'interval_seconds': 60,
                'batch_size': 100
            },
            'event_logs': [
                {'name': 'Security', 'enabled': True},
                {'name': 'System', 'enabled': True},
                {'name': 'Application', 'enabled': True},
                {'name': 'Microsoft-Windows-PowerShell/Operational', 'enabled': True},
                {'name': 'Microsoft-Windows-Windows Defender/Operational', 'enabled': True}
            ]
        }

    def collect_events(self, log_name: str, max_events: int = 100) -> List[Dict[str, Any]]:
        """
        Collect events from a Windows Event Log

        Args:
            log_name: Name of the event log (e.g., 'Security', 'System')
            max_events: Maximum number of events to collect

        Returns:
            List of event dictionaries
        """
        events = []

        try:
            # Open event log
            hand = win32evtlog.OpenEventLog(None, log_name)

            # Read events
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

            total = 0
            while total < max_events:
                event_batch = win32evtlog.ReadEventLog(hand, flags, 0)

                if not event_batch:
                    break

                for event in event_batch:
                    # Parse event
                    parsed_event = self._parse_event(event, log_name)

                    # Check if we've seen this event before
                    if self._is_new_event(log_name, event.RecordNumber):
                        events.append(parsed_event)
                        total += 1

                        if total >= max_events:
                            break

            win32evtlog.CloseEventLog(hand)

            # Update last seen event ID
            if events:
                self.last_event_ids[log_name] = events[0]['record_number']

            logger.info(f"Collected {len(events)} new events from {log_name}")

        except Exception as e:
            logger.error(f"Error collecting events from {log_name}: {str(e)}")

        return events

    def _parse_event(self, event, log_name: str) -> Dict[str, Any]:
        """Parse Windows Event into dictionary"""

        # Get event time
        try:
            event_time = event.TimeGenerated.isoformat()
        except:
            event_time = datetime.now().isoformat()

        # Get event message
        try:
            event_message = win32evtlogutil.SafeFormatMessage(event, log_name)
        except:
            event_message = "Unable to format message"

        # Get event data (additional parameters)
        event_data = {}
        if event.StringInserts:
            for i, data in enumerate(event.StringInserts):
                event_data[f"param{i+1}"] = data

        # Build event dictionary
        parsed = {
            'timestamp': event_time,
            'host_name': self.hostname,
            'event_channel': log_name,
            'event_code': event.EventID & 0xFFFF,  # Mask to get actual event ID
            'event_type': self._get_event_type(event.EventType),
            'source_name': event.SourceName,
            'message': event_message,
            'record_number': event.RecordNumber,
            'event_data': event_data,
            'severity': self._get_severity(event.EventType),
            'computer': event.ComputerName
        }

        return parsed

    def _get_event_type(self, event_type: int) -> str:
        """Convert event type code to string"""
        types = {
            win32con.EVENTLOG_ERROR_TYPE: 'Error',
            win32con.EVENTLOG_WARNING_TYPE: 'Warning',
            win32con.EVENTLOG_INFORMATION_TYPE: 'Information',
            win32con.EVENTLOG_AUDIT_SUCCESS: 'Audit Success',
            win32con.EVENTLOG_AUDIT_FAILURE: 'Audit Failure'
        }
        return types.get(event_type, 'Unknown')

    def _get_severity(self, event_type: int) -> str:
        """Get severity level from event type"""
        if event_type == win32con.EVENTLOG_ERROR_TYPE:
            return 'High'
        elif event_type == win32con.EVENTLOG_WARNING_TYPE:
            return 'Medium'
        elif event_type == win32con.EVENTLOG_AUDIT_FAILURE:
            return 'High'
        else:
            return 'Low'

    def _is_new_event(self, log_name: str, record_number: int) -> bool:
        """Check if event is new (not seen before)"""
        if log_name not in self.last_event_ids:
            return True
        return record_number > self.last_event_ids[log_name]

    def send_events(self, events: List[Dict[str, Any]]) -> bool:
        """
        Send events to SIEM API

        Args:
            events: List of event dictionaries

        Returns:
            True if successful, False otherwise
        """
        if not events:
            return True

        try:
            headers = {
                'Content-Type': 'application/json',
                'X-API-Key': self.api_key
            }

            payload = {
                'events': events,
                'source': 'windows-collector',
                'collector_version': '1.0.0'
            }

            response = requests.post(
                self.api_url,
                json=payload,
                headers=headers,
                timeout=30
            )

            if response.status_code == 200:
                logger.info(f"Successfully sent {len(events)} events to API")
                return True
            else:
                logger.error(f"API returned status code {response.status_code}: {response.text}")
                return False

        except requests.exceptions.RequestException as e:
            logger.error(f"Error sending events to API: {str(e)}")
            return False

    def run_once(self):
        """Run one collection cycle"""
        logger.info("Starting collection cycle")

        all_events = []

        # Collect from each configured event log
        for log_config in self.config['event_logs']:
            if not log_config.get('enabled', True):
                continue

            log_name = log_config['name']
            events = self.collect_events(log_name, self.batch_size)
            all_events.extend(events)

        # Send events in batches
        if all_events:
            # Split into batches if too many
            for i in range(0, len(all_events), self.batch_size):
                batch = all_events[i:i + self.batch_size]
                self.send_events(batch)
        else:
            logger.info("No new events to send")

    def run_forever(self):
        """Run collection continuously"""
        logger.info(f"Starting continuous collection (interval: {self.collection_interval}s)")

        while True:
            try:
                self.run_once()
            except Exception as e:
                logger.error(f"Error in collection cycle: {str(e)}")

            time.sleep(self.collection_interval)


def create_default_config():
    """Create default configuration file"""
    config = {
        'api': {
            'url': 'http://localhost:8000/api/v1/logs/batch',
            'api_key': 'your-api-key-here'
        },
        'collection': {
            'interval_seconds': 60,
            'batch_size': 100
        },
        'event_logs': [
            {'name': 'Security', 'enabled': True},
            {'name': 'System', 'enabled': True},
            {'name': 'Application', 'enabled': True},
            {'name': 'Microsoft-Windows-PowerShell/Operational', 'enabled': True},
            {'name': 'Microsoft-Windows-Windows Defender/Operational', 'enabled': True}
        ]
    }

    with open('collector_config.yaml', 'w') as f:
        yaml.dump(config, f, default_flow_style=False)

    logger.info("Created default configuration file: collector_config.yaml")


if __name__ == "__main__":
    import sys

    # Check if config exists, create if not
    if not Path('collector_config.yaml').exists():
        create_default_config()
        print("Created default config file. Please edit collector_config.yaml with your API details.")
        print("Then run the script again.")
        sys.exit(0)

    # Create and run collector
    collector = EventLogCollector()

    if len(sys.argv) > 1 and sys.argv[1] == 'once':
        # Run once for testing
        collector.run_once()
    else:
        # Run continuously
        try:
            collector.run_forever()
        except KeyboardInterrupt:
            logger.info("Collector stopped by user")
