"""Fail-closed, evidence-gated ServiceNow delivery and SNS review notifications."""
import hashlib
import json
import os
import re
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
import base64

CLOSED = {'6', '7', '8'}  # instance-specific states; also inspect active flag
HEX = re.compile(r'^[0-9a-fA-F]{32}$')

class DeliveryError(RuntimeError):
    pass

def validated(result, retrieval_complete):
    if not retrieval_complete or result.get('final_status') != 'VALIDATED':
        return False
    v = result.get('validation', {})
    catalog = result.get('catalog', {})
    return v.get('passed') is True and isinstance(catalog, dict) and bool(catalog) and bool(result.get('analysis', '').strip())

class ServiceNow:
    def __init__(self, origin, username, password, transport=None):
        if not origin.startswith('https://') or '/' in origin[8:].rstrip('/') or not username or not password:
            raise ValueError('HTTPS ServiceNow origin and credentials required')
        self.origin = origin.rstrip('/')
        self.username = username
        self.password = password
        self.transport = transport or self._request

    def _request(self, method, path, payload=None):
        token = base64.b64encode((self.username + ':' + self.password).encode()).decode()
        req = Request(self.origin + path, data=json.dumps(payload).encode() if payload is not None else None,
                      headers={'Authorization': 'Basic ' + token, 'Accept': 'application/json', 'Content-Type': 'application/json'}, method=method)
        try:
            with urlopen(req, timeout=12) as response:
                return json.load(response).get('result')
        except (HTTPError, URLError, TimeoutError, ValueError):
            raise DeliveryError('ServiceNow operation failed; reconcile before replay') from None

    def deliver(self, correlation, description, result):
        # Only allowlist fields; never send state, resolution, closure or remediation.
        query = urlencode({'sysparm_query': 'correlation_id=' + correlation, 'sysparm_fields': 'sys_id,number,state,active,correlation_id', 'sysparm_limit': '2'})
        matches = self.transport('GET', '/api/now/table/incident?' + query, None)
        if not isinstance(matches, list):
            raise DeliveryError('Invalid incident search response')
        if len(matches) > 1:
            raise DeliveryError('Ambiguous incident correlation; manual reconciliation needed')
        notes = 'AEGISFLOW VALIDATED INVESTIGATION\n' + result['analysis'][:12000] + '\nNo automated remediation, resolution or closure.'
        if matches:
            incident = matches[0]
            sys_id = incident.get('sys_id', '')
            if not HEX.fullmatch(sys_id):
                raise DeliveryError('Invalid incident ID')
            if str(incident.get('active', '')).lower() in ('false', '0') or str(incident.get('state')) in CLOSED:
                return {'outcome': 'HUMAN_REVIEW_CLOSED_INCIDENT', 'sys_id': sys_id}
            self.transport('PATCH', '/api/now/table/incident/' + sys_id, {'work_notes': notes})
            return {'outcome': 'UPDATED', 'sys_id': sys_id}
        response = self.transport('POST', '/api/now/table/incident', {
            'correlation_id': correlation,
            'short_description': ('AEGISFLOW - ' + description)[:160],
            'description': 'Evidence-backed AegisFlow investigation. See work notes.',
            'work_notes': notes,
        })
        if not isinstance(response, dict) or not HEX.fullmatch(str(response.get('sys_id', ''))):
            raise DeliveryError('Creation outcome uncertain; reconcile before retry')
        return {'outcome': 'CREATED', 'sys_id': response['sys_id'], 'number': response.get('number', '')}

def correlation_id(payload, description):
    detail = payload.get('detail') or {}
    alarm = detail.get('alarmName') or detail.get('alarm-name') or description
    # Correlate repeated alarms by AWS account, region and alarm, not event UUID.
    identity = '|'.join([str(payload.get('account', '')), str(payload.get('region', '')), str(alarm)])
    return 'AEGISFLOW-' + hashlib.sha256(identity.encode()).hexdigest()[:32]

def review_message(event_id, description, reason, report_key):
    return json.dumps({'event_id': event_id, 'alarm': description, 'status': 'HUMAN_REVIEW_REQUIRED',
                       'reason': str(reason)[:1000], 'report_key': report_key,
                       'action': 'Human must assess evidence and decide whether to create or update ServiceNow. No automatic incident write.'})
