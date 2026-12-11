"""Deterministic, conservative extraction of operational log evidence."""
import re
from datetime import datetime
from typing import Any

STAMP = re.compile(r'^\s*(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))(?=\s|$)')

def extract_evidence(logs: str) -> dict[str, Any]:
    evidence = {
        'http_errors': [], 'database_timeouts_ms': [],
        'active_connections': None, 'max_connections': None,
        'connection_acquisition_failed': False,
        'cpu_percent': None, 'memory_oom': False,
        'auth_failures': 0, 'slow_queries_ms': [],
        'queue_processing_failures': 0,
    }
    for line in logs.splitlines():
        stamp = STAMP.match(line)
        event_time = None
        if stamp:
            try:
                datetime.fromisoformat(stamp.group(1).replace('Z', '+00:00'))
                event_time = stamp.group(1).replace(' ', 'T')
            except ValueError:
                pass
        m = re.search(r'\bHTTP\s+([1-5]\d\d)\b', line, re.I)
        if m and int(m.group(1)) >= 500:
            entry = {'status': int(m.group(1)), 'source': line[:1000]}
            if event_time: entry['timestamp'] = event_time
            evidence['http_errors'].append(entry)
        m = re.search(r'database connection timeout after\s+(\d+)\s*ms', line, re.I)
        if m: evidence['database_timeouts_ms'].append(int(m.group(1)))
        m = re.search(r'active connections:\s*(\d+)', line, re.I)
        if m: evidence['active_connections'] = int(m.group(1))
        m = re.search(r'connection pool maximum:\s*(\d+)', line, re.I)
        if m: evidence['max_connections'] = int(m.group(1))
        if re.search(r'failed to acquire database connection', line, re.I):
            evidence['connection_acquisition_failed'] = True
        m = re.search(r'\b(?:CPU(?: utilization| usage)?|cpu_percent)\s*[:=]\s*(\d+(?:\.\d+)?)\s*%', line, re.I)
        if m and 0 <= float(m.group(1)) <= 100: evidence['cpu_percent'] = float(m.group(1))
        if re.search(r'\b(?:out of memory|outofmemory|oomkilled|oom killer|java\.lang\.outofmemoryerror)\b', line, re.I):
            evidence['memory_oom'] = True
        if re.search(r'\b(?:authentication failed|login failed|invalid credentials|unauthorized login|failed password)\b', line, re.I):
            evidence['auth_failures'] += 1
        m = re.search(r'\b(?:slow (?:sql )?query|query duration|sql query took)\b[^\n]*?\b(\d+)\s*ms\b', line, re.I)
        if m: evidence['slow_queries_ms'].append(int(m.group(1)))
        if re.search(r'\b(?:sqs message processing failed|failed to process (?:sqs )?message|queue processing failed|message moved to dlq)\b', line, re.I):
            evidence['queue_processing_failures'] += 1
    a, b = evidence['active_connections'], evidence['max_connections']
    evidence['pool_at_capacity'] = a is not None and b is not None and b > 0 and a >= b
    return evidence
