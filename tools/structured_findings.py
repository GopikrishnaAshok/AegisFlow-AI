"""Evidence-bound finding schema and conservative validation."""
import json
from datetime import datetime
from typing import Any

ALLOWED_FINDINGS = {
    'http_500': {'evidence_ids': ['http_error'], 'description': 'An HTTP 500 response was logged.'},
    'http_5xx': {'evidence_ids': ['http_error'], 'description': 'An HTTP server error was logged.'},
    'database_timeout': {'evidence_ids': ['database_timeout'], 'description': 'A database connection timeout was logged.'},
    'pool_at_capacity': {'evidence_ids': ['active_connections','max_connections'], 'description': 'The connection pool was at capacity.'},
    'connection_acquisition_failed': {'evidence_ids': ['acquisition_failure'], 'description': 'Database connection acquisition failed.'},
    'high_cpu': {'evidence_ids': ['cpu_utilization'], 'description': 'A high CPU utilization sample was logged.'},
    'memory_oom': {'evidence_ids': ['memory_oom'], 'description': 'An out-of-memory event was logged.'},
    'auth_failure': {'evidence_ids': ['auth_failures'], 'description': 'Authentication failures were logged.'},
    'slow_query': {'evidence_ids': ['slow_query'], 'description': 'A slow database query was logged.'},
    'queue_processing_failure': {'evidence_ids': ['queue_failure'], 'description': 'A queue-processing failure was logged.'},
}
ALLOWED_HYPOTHESES = {
    'pool_exhaustion': {'evidence_ids': ['active_connections','max_connections','acquisition_failure'], 'description': 'Pool saturation may have contributed to the incident.'},
    'database_connectivity': {'evidence_ids': ['database_timeout','acquisition_failure'], 'description': 'Database connectivity problems may have contributed to the incident.'},
    'cpu_pressure': {'evidence_ids': ['cpu_utilization'], 'description': 'CPU pressure may have affected performance.'},
    'memory_pressure': {'evidence_ids': ['memory_oom'], 'description': 'Memory exhaustion may have affected availability.'},
    'query_latency': {'evidence_ids': ['slow_query'], 'description': 'Query latency may have contributed to the incident.'},
    'queue_delivery_issue': {'evidence_ids': ['queue_failure'], 'description': 'Queue processing failures may have affected message delivery.'},
}

def build_evidence_catalog(evidence: dict[str, Any]) -> dict[str, Any]:
    c = {}
    errors = evidence.get('http_errors') or []
    if errors:
        first = errors[0]
        c['http_error'] = {'status': first.get('status')}
        stamp = first.get('timestamp')
        if stamp is not None: c['http_error']['timestamp'] = stamp
    if evidence.get('database_timeouts_ms'):
        c['database_timeout'] = {'observed_duration_ms': evidence['database_timeouts_ms'][0]}
    for src, dest in [('active_connections','active_connections'),('max_connections','max_connections')]:
        if evidence.get(src) is not None: c[dest] = {'value': evidence[src]}
    if evidence.get('connection_acquisition_failed') is True: c['acquisition_failure'] = {'value': True}
    if evidence.get('cpu_percent') is not None: c['cpu_utilization'] = {'percent': evidence['cpu_percent']}
    if evidence.get('memory_oom') is True: c['memory_oom'] = {'observed': True}
    if evidence.get('auth_failures', 0) > 0: c['auth_failures'] = {'count': evidence['auth_failures']}
    if evidence.get('slow_queries_ms'): c['slow_query'] = {'duration_ms': evidence['slow_queries_ms'][0]}
    if evidence.get('queue_processing_failures', 0) > 0: c['queue_failure'] = {'count': evidence['queue_processing_failures']}
    return c

def validate_structured_findings(findings: Any, catalog: dict[str, Any]) -> dict[str, Any]:
    issues = []
    if not isinstance(findings, dict): return {'passed': False, 'issues': ['Findings must be a JSON object.']}
    if set(findings) != {'observations','hypotheses'}: issues.append('Unexpected or missing top-level fields.')
    if 'http_error' in catalog:
        t = catalog['http_error'].get('timestamp')
        if t is not None:
            try:
                if not isinstance(t, str) or datetime.fromisoformat(t.replace('Z','+00:00')).tzinfo is None: raise ValueError()
            except (ValueError, TypeError): issues.append('Invalid HTTP evidence timestamp.')
    for field, allowed in [('observations',ALLOWED_FINDINGS),('hypotheses',ALLOWED_HYPOTHESES)]:
        entries = findings.get(field)
        if not isinstance(entries,list): issues.append(f'{field} must be a list.'); continue
        seen = set()
        for i, item in enumerate(entries):
            if not isinstance(item,dict) or set(item) != {'code','evidence_ids'}:
                issues.append(f'{field}[{i}] has missing or extra fields.'); continue
            code, refs = item['code'], item['evidence_ids']
            if not isinstance(code,str) or code not in allowed: issues.append(f'Unknown {field} code: {code!r}.'); continue
            if code in seen: issues.append(f'Duplicate finding: {code}.')
            seen.add(code)
            if not isinstance(refs,list) or any(not isinstance(r,str) for r in refs) or len(refs)!=len(set(refs)):
                issues.append(f'Invalid evidence IDs for {code}.'); continue
            required = set(allowed[code]['evidence_ids'])
            if set(refs) != required: issues.append(f'{code} must reference exactly: {sorted(required)}.')
            if required - set(catalog): issues.append(f'{code} references unavailable evidence: {sorted(required-set(catalog))}.'); continue
            if code == 'http_500' and catalog['http_error'].get('status') != 500: issues.append('HTTP 500 is not supported by evidence.')
            if code == 'http_5xx' and not (isinstance(catalog['http_error'].get('status'),int) and 500 <= catalog['http_error']['status'] <= 599): issues.append('HTTP 5xx is not supported by evidence.')
            if code in ('pool_at_capacity','pool_exhaustion'):
                a = catalog.get('active_connections',{}).get('value'); b = catalog.get('max_connections',{}).get('value')
                if any(isinstance(v,bool) or not isinstance(v,(int,float)) for v in (a,b)) or b <= 0 or a < b: issues.append('Pool saturation is not established.')
            if code in ('high_cpu','cpu_pressure'):
                v = catalog['cpu_utilization'].get('percent')
                if isinstance(v,bool) or not isinstance(v,(int,float)) or not 90 <= v <= 100: issues.append('High CPU threshold (90%) not established.')
            if code in ('memory_oom','memory_pressure') and catalog['memory_oom'].get('observed') is not True: issues.append('OOM not established.')
            if code == 'auth_failure' and catalog['auth_failures'].get('count',0) <= 0: issues.append('Authentication failures not established.')
            if code in ('slow_query','query_latency') and catalog['slow_query'].get('duration_ms',0) <= 0: issues.append('Query latency not established.')
            if code in ('queue_processing_failure','queue_delivery_issue') and catalog['queue_failure'].get('count',0) <= 0: issues.append('Queue failure not established.')
    return {'passed': not issues, 'issues': issues}

def render_structured_report(incident_id: str, findings: dict[str, Any], catalog: dict[str, Any]) -> str:
    lines = [f'# Incident Investigation: {incident_id}', '', '## Observed Facts']
    lines.extend('- '+ALLOWED_FINDINGS[item['code']]['description'] for item in findings['observations'])
    if not findings['observations']: lines.append('- No supported observations selected.')
    lines += ['', '## Root Cause Hypotheses']
    lines.extend('- '+ALLOWED_HYPOTHESES[item['code']]['description']+' (Evidence: '+', '.join(item['evidence_ids'])+')' for item in findings['hypotheses'])
    if not findings['hypotheses']: lines.append('- Insufficient evidence to select a hypothesis.')
    lines += ['', '## Evidence Catalog', '```json', json.dumps(catalog,indent=2), '```', '', '## Safe Read-Only Troubleshooting', '- Correlate incident time with relevant logs and metrics.', '- Inspect the affected component without modifying production.', '', '## Assessment', 'Hypotheses are not confirmed root causes. No production changes were performed.']
    return '\n'.join(lines)
