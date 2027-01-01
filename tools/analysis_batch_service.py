"""Private HTTPS listener for the Gateway's opt-in D-104 runtime."""
import argparse
import http.client
import logging
import re
import socket
import ssl
import threading
import time
import uuid
from contextvars import ContextVar
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

from tools.retry_after import retry_seconds
from tools.owner_timeouts import SEMANTIC_READ_SECONDS
from tools.analysis_batch_clock import discipline
from tools.analysis_batch_mandate import (
    AUTHORIZATION_INVALID, AUTHORIZATION_TLS, AUTHORIZATION_UNAVAILABLE, DISCOVERY_BINDING_HEADER,
    ACTIONS, HUMAN_ACTIONS, UNAVAILABLE, BatchMandates, Clock,
)
from tools.analysis_batch_protocol import (
    Denied, INSTALLATIONS, INSTALLATION_V3, MAX_REQUEST, digest, exact, hash_ref, identity_value, local_profile, parse, require,
    signing_key, token, uuid_ref, wire, INVALID_BATCH,
)
from tools.analysis_batch_store import BatchMandateAudit
from tools.authority_credentials import credential

BASE = '/internal/analysis-batch/v1/'
LOG = logging.getLogger(__name__)
ROUTES = {BASE + action: action for action in ACTIONS}
AUTHORIZATION_PATH = '/api/internal/v1/authorization/analysis-mandates/'
AUTHORIZATION_LIMIT = 16_384
# Each handler runs in its own context. Shared HTTPS clients keep their
# configured limits even when another dispatch has almost expired.
DISPATCH_DEADLINE = ContextVar('dispatch_deadline', default=None)
AUTHORIZATION_ERRORS = {
    400: {'INVALID_REQUEST'},
    401: {'GATEWAY_AUTHENTICATION_REQUIRED', 'HUMAN_AUTHENTICATION_REQUIRED'},
    403: {'GATEWAY_WORKLOAD_DENIED', 'MANDATE_BINDING_MISMATCH', 'HUMAN_PROOF_REQUIRED',
          'HUMAN_PROOF_INVALID', 'REAUTHENTICATION_REQUIRED', 'OPERATION_DENIED', 'PRINCIPAL_INACTIVE',
          'CURRENT_RIGHTS_DENIED', 'RIGHTS_CHANGED', 'POLICY_EPOCH_CHANGED', 'POLICY_CHANGED',
          'MANDATE_REVOKED', 'MANDATE_EXPIRED', 'REVOCATION_DENIED'},
    404: {'MANDATE_NOT_FOUND'},
    409: {'CSV_TARGET_ALREADY_ADMITTED', 'ISSUE_KEY_CONFLICT', 'MANDATE_VERSION_CHANGED', 'MANDATE_GENERATION_CHANGED',
          'MANDATE_NOT_RENEWABLE', 'DEADLINE_NOT_REACHED'},
    500: {'REGISTRY_FAILURE'},
    503: {'CURRENT_RIGHTS_UNAVAILABLE', 'RIGHTS_EVIDENCE_INVALID', 'CLOCK_UNVERIFIED', 'REGISTRY_UNAVAILABLE'},
}


def transient(status):
    return status in (408, 425, 429) or 500 <= status <= 599


class HTTPS:
    def __init__(self, config, timeout, *, origin=False):
        if not exact(config, 'url caFile certFile keyFile') or not all(isinstance(v, str) and v for v in config.values()):
            raise ValueError('explicit HTTPS trust and client certificate required')
        url = urlsplit(config['url'])
        if (url.scheme != 'https' or not url.hostname or url.username is not None or url.password is not None
                or url.query or url.fragment or url.path.startswith('//') or (origin and url.path not in ('', '/'))):
            raise ValueError('invalid configured HTTPS destination')
        self.host, self.port, self.path = url.hostname, url.port, url.path
        self.timeout = timeout
        self.context = tls_context(config, server=False)

    def connection(self):
        return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self.context)

    def reachable(self):
        connection = self.connection()
        try:
            connection.connect()
        finally:
            connection.close()

    def post(self, path, body, headers, limit, failure, *, invalid=None, tls_failure=None, before_send=None):
        started = time.monotonic()
        deadline = DISPATCH_DEADLINE.get()
        timeout = self.timeout if deadline is None else min(self.timeout, deadline - started)
        require(timeout > 0, 503, failure)
        connection = self.connection()
        connection.timeout = timeout
        timer = None
        try:
            connection.connect()
            remaining = timeout - (time.monotonic() - started)
            require(remaining > 0, 503, failure)
            peer_socket = connection.sock

            def interrupt():
                try:
                    peer_socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

            # Limit the full response as well as each socket read. A peer
            # sending occasional bytes cannot renew the attempt indefinitely.
            timer = threading.Timer(remaining, interrupt)
            timer.daemon = True
            timer.start()
            if before_send is not None:
                before_send()
            connection.request('POST', path, body, headers)
            with connection.getresponse() as response:
                status = response.status
                safe = {}
                retry = retry_seconds(response.getheader('Retry-After'), time.time())
                if retry:
                    safe['Retry-After'] = str(retry)
                    if status in (408, 425, 429, 503):
                        # Deliver the owner's pacing even if the body stalls.
                        return status, b'', safe
                try:
                    data = response.read(limit + 1)
                    require(time.monotonic() - started < timeout, 503, failure)
                    # A connection cut before the end is an outage, not an invalid document.
                    require(len(data) > limit or response.length in (0, None), 503, failure)
                    require(len(data) <= limit and not 300 <= status < 400, 502 if invalid else 503, invalid or failure)
                except (Denied, OSError, http.client.HTTPException):
                    if not transient(status):
                        raise
                    data = b''
                return status, data, safe
        except ssl.SSLError as exc:
            raise Denied(503, tls_failure or failure) from exc
        except (OSError, http.client.HTTPException) as exc:
            raise Denied(503, failure) from exc
        finally:
            if timer is not None:
                timer.cancel()
            connection.close()

    def evidence(self, body, *, before_send=None):
        headers = {'Content-Type': 'application/json', 'Cache-Control': 'no-store'}
        status, raw, headers = self.post(self.path or '/', body, headers, MAX_REQUEST, UNAVAILABLE,
                                         before_send=before_send)
        if transient(status):
            raise Denied(status, UNAVAILABLE, headers.get('Retry-After'))
        if status in (401, 403):
            raise Denied(403, 'ANALYSIS_EVIDENCE_CHANNEL_DENIED')
        if status in (400, 404, 405, 422) and parse(body).get('action') == 'csv-target':
            raise Denied(403, 'ANALYSIS_WORK_NOT_BOUND')
        require(status == 200, 503, UNAVAILABLE)
        try:
            return parse(raw)
        except Denied as exc:
            raise Denied(503, UNAVAILABLE) from exc

    def send(self, path, body, headers, limit, *, before_send=None, columns=False):
        return self.post(path, body, headers, limit, 'ANALYSIS_OWNER_OUTCOME_UNCERTAIN',
                         invalid=INVALID_BATCH if columns else None, before_send=before_send)


# Authorization owns the atomic transitions. A replay may return a terminal
# state, but it can never admit work or turn that state back into ACTIVE.
MANDATE_VERSIONS = {'ACTIVE': 1, 'REVOKED': 2, 'EXPIRED': 2}
RESULT_STATES = {
    'issue': tuple(MANDATE_VERSIONS),
    'read': tuple(MANDATE_VERSIONS),
    'admit': ('ACTIVE',),
    'expire': ('EXPIRED', 'REVOKED'),
    'revoke': ('REVOKED',),
}


def mine_page(page):
    # MandateRecovery.Page for the chatbot is never an operator view.
    if not (exact(page, 'items truncated canWrite') and page['canWrite'] is False
            and type(page['truncated']) is bool and isinstance(page['items'], list)
            and len(page['items']) <= 50 and (not page['truncated'] or len(page['items']) == 50)):
        return False
    return all(exact(row, 'id generation version assetId profileId expiresAtMs')
               and uuid_ref(row['id'], v4=True) and uuid_ref(row['profileId'])
               and (row['assetId'] is None or uuid_ref(row['assetId']))
               and all(type(row[k]) is int and 0 < row[k] < 2**63
                       for k in ('generation', 'version', 'expiresAtMs'))
               for row in page['items'])


class Authorization(HTTPS):
    def __init__(self, config, timeout):
        super().__init__(config, timeout, origin=True)

    def command(self, action, payload, bearer=None, *, before_send=None):
        body = wire(payload)
        require(len(body) <= AUTHORIZATION_LIMIT, 413, 'ANALYSIS_AUTHORIZATION_REQUEST_TOO_LARGE')
        headers = {'Content-Type': 'application/json', 'Cache-Control': 'no-store'}
        if action in HUMAN_ACTIONS and bearer is not None:
            headers['Authorization'] = bearer
        status, raw, response_headers = self.post(AUTHORIZATION_PATH + action, body, headers,
                                                  AUTHORIZATION_LIMIT, AUTHORIZATION_UNAVAILABLE,
                                                  invalid=AUTHORIZATION_INVALID, tls_failure=AUTHORIZATION_TLS,
                                                  before_send=before_send)
        try:
            view = parse(raw)
        except Denied as exc:
            if transient(status):
                raise Denied(status, AUTHORIZATION_UNAVAILABLE, response_headers.get('Retry-After')) from exc
            raise Denied(502, AUTHORIZATION_INVALID) from exc
        if status != 200:
            known = (exact(view, 'code') and isinstance(view['code'], str)
                     and view['code'] in AUTHORIZATION_ERRORS.get(status, ()))
            if transient(status):
                code = view['code'] if known else AUTHORIZATION_UNAVAILABLE
                raise Denied(status, code, response_headers.get('Retry-After'))
            require(known, 502, AUTHORIZATION_INVALID)
            raise Denied(status, view['code'])
        if action == 'mine':
            require(mine_page(view), 502, AUTHORIZATION_INVALID)
            return view
        fields = 'mandateRef generation version state analysisId expiresAtMs'
        if isinstance(view, dict) and 'tableDiscoveryVersion' in view:
            require(type(view['tableDiscoveryVersion']) is int and view['tableDiscoveryVersion'] == 1,
                    502, AUTHORIZATION_INVALID)
            fields += ' tableDiscoveryVersion'
        if action == 'admit':
            fields += ' receiptContext'
            if payload['operation'] == 'csv-target':
                fields += ' authentication'
        require(exact(view, fields)
                and uuid_ref(view['mandateRef'], v4=True) and hash_ref(view['analysisId'])
                and type(view['generation']) is int and view['generation'] == payload['generation']
                and type(view['version']) is int and type(view['expiresAtMs']) is int
                and 0 < view['expiresAtMs'] <= 2**63 - 1
                and view['state'] in RESULT_STATES[action]
                and view['version'] == MANDATE_VERSIONS[view['state']]
                and all(view[k] == payload[k] for k in ('mandateRef', 'analysisId') if k in payload)
                and (action != 'admit' or view['version'] == payload['expectedVersion']),
                502, AUTHORIZATION_INVALID)
        return view


def tls_identity(connection):
    """ouf.tls-identity.v1 on the leaf authenticated by the listener's TLS context."""
    der = connection.getpeercert(binary_form=True)
    if not der:
        return None
    names = connection.getpeercert().get('subjectAltName', ())
    uris = [value for kind, value in names if kind == 'URI' and value.startswith('spiffe://')]
    if not uris:
        return digest(der)
    if len(uris) != 1 or not re.fullmatch(
            r'spiffe://[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?/ouf/[a-z0-9][a-z0-9-]{0,62}', uris[0]):
        return None
    return digest(uris[0].encode('ascii'))


def tls_context(config, *, server):
    if server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_verify_locations(cafile=config['caFile'])
        # Missing certificates reach the handler solely to produce an audited
        # denial. A supplied certificate must pass CA validation in the handshake.
        context.verify_mode = ssl.CERT_OPTIONAL
    else:
        context = ssl.create_default_context(cafile=config['caFile'])
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(config['certFile'], config['keyFile'])
    return context


class Listener(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, api, tls, pins, timeout, capacity):
        super().__init__(address, Handler)
        self.api, self.tls, self.pins, self.timeout = api, tls, pins, timeout
        self.workers = threading.BoundedSemaphore(capacity + 4)
        self.data = threading.BoundedSemaphore(capacity)
        self.ready_until = 0

    def process_request(self, request, client_address):
        if not self.workers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.workers.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(self.timeout)
            try:
                wrapped = self.tls.wrap_socket(request, server_side=True)
            except OSError:
                LOG.info('ANALYSIS_TLS_PEER_REJECTED')
                self.shutdown_request(request)
                return
            super().process_request_thread(wrapped, client_address)
        finally:
            self.workers.release()

    def handle_error(self, request, client_address):
        LOG.error('ANALYSIS_LISTENER_REQUEST_FAILED')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body=b'', headers=None):
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        for name in ('Retry-After', DISCOVERY_BINDING_HEADER):
            if headers and name in headers:
                self.send_header(name, headers[name])
        self.end_headers()
        if body:
            self.wfile.write(body)

    def problem(self, error):
        body = {'code': error.code}
        if getattr(self.server.api.config, 'csv_external_discovery_v2', False) is True:
            if error.code == 'MEANING_VERIFICATION_UNAVAILABLE':
                seconds = retry_seconds(error.retry_after, time.time()) or 5
                error.retry_after = str(seconds)
                body.update(status='WAITING', retryable=True, retryAfterSeconds=seconds)
            elif error.code in ('SEM_DISCOVERY_ARGUMENTS_INVALID', 'MEANING_ORIGIN_DENIED',
                                 'UNSAFE_MEANING_TERMS', 'MEANING_METADATA_STALE'):
                body.update(status='REJECTED', retryable=False)
                if error.operation_id:
                    body['operationId'] = error.operation_id
        self.reply(error.status, wire(body), {'Retry-After': error.retry_after} if error.retry_after else None)

    def do_GET(self):
        if self.path == '/health/live':
            self.reply(204)
        elif self.path == '/health/ready':
            try:
                clock = self.server.api.clock
                clock.checked()
                ready = clock.monotonic() < self.server.ready_until
                if local_profile(self.server.api.config):
                    ready = ready and clock.mcp_ready()
            except Denied:
                if local_profile(self.server.api.config):
                    self.server.ready_until = 0
                ready = False
            self.reply(204 if ready else 503)
        else:
            self.reply(404)

    def do_POST(self):
        action = ROUTES.get(self.path)
        if action is None:
            self.reply(404)
            return
        peer = self.server.pins.get(tls_identity(self.connection))
        if peer is None or (peer != 'mcp' and action not in HUMAN_ACTIONS):
            self.run_action(action, b'', peer, None)
            return
        slot = self.server.data if action in ('dispatch', 'issue', 'prepare', 'csv-target') else None
        if slot and not slot.acquire(blocking=False):
            self.reject(action, Denied(429, 'ANALYSIS_CAPACITY_EXCEEDED', '1'))
            return
        try:
            lengths = self.headers.get_all('Content-Length', [])
            authorizations = self.headers.get_all('Authorization', [])
            names = [name.lower() for name in self.headers]
            if (action == 'dispatch' and getattr(self.server.api.config, 'csv_reader_proofs', False) is True
                    and len(lengths) == 1 and token(lengths[0], r'[1-9][0-9]{0,18}')):
                require(int(lengths[0]) <= MAX_REQUEST, 413, 'ROW_SIZE')
            require(len(names) == len(set(names)) and not any(k.startswith('x-ouf-') for k in names)
                    and len(lengths) == 1 and token(lengths[0], r'[1-9][0-9]{0,5}')
                    and int(lengths[0]) <= MAX_REQUEST and not self.headers.get_all('Transfer-Encoding')
                    and not self.headers.get_all('Content-Encoding') and len(authorizations) <= 1
                    and self.headers.get('Content-Type') == 'application/json',
                    400, 'ANALYSIS_REQUEST_ENVELOPE_INVALID')
            try:
                body = self.rfile.read(int(lengths[0]))
            except TimeoutError as exc:
                raise Denied(408, 'ANALYSIS_REQUEST_TIMEOUT') from exc
            require(len(body) == int(lengths[0]), 400, 'ANALYSIS_REQUEST_ENVELOPE_INVALID')
            self.run_action(action, body, peer, authorizations[0] if authorizations else None)
        except Denied as error:
            self.reject(action, error)
        finally:
            if slot:
                slot.release()

    def run_action(self, action, body, peer, bearer):
        token = None
        if action in ('dispatch', 'csv-target'):
            token = DISPATCH_DEADLINE.set(time.monotonic() + SEMANTIC_READ_SECONDS)
        try:
            status, result, headers = self.server.api.handle(action, body, peer, bearer)
        except Denied as error:
            if action == 'csv-target' and transient(error.status):
                error.retry_after = str(retry_seconds(error.retry_after, time.time()) or 5)
            self.problem(error)
            return
        finally:
            if token is not None:
                DISPATCH_DEADLINE.reset(token)
        self.reply(status, result, headers)

    def reject(self, action, error):
        self.server.api.record_event(dict(action=action, correlationId=str(uuid.uuid4())), 'DENIED', error.code)
        self.problem(error)


def positive_int(config, field, lower, upper):
    value = config[field]
    if type(value) is not int or not lower <= value <= upper:
        raise ValueError(f'invalid {field}')
    return value


def application(config):
    fields = ('contract installationId issuer audience workload authorization mcpState semantic clockSkewMs '
              'timeoutSeconds readinessSeconds maxResultBytes dispatchCapacity listen')
    if not isinstance(config, dict) or config.get('contract') not in INSTALLATIONS:
        raise ValueError('closed installation profile required')
    local = config['contract'] == INSTALLATION_V3
    fields += ' localClock' if local else ' rights'
    for flag in ('rowModelEnabled', 'rowModelV2Enabled', 'csvReaderProofsEnabled', 'columnMeaningEnabled',
                 'csvExternalDiscoveryV2Enabled'):
        if flag in config:
            if type(config[flag]) is not bool:
                raise ValueError(f'invalid {flag}')
            fields += ' ' + flag
    if config.get('columnMeaningEnabled') and not (config.get('rowModelEnabled') and config.get('rowModelV2Enabled')):
        raise ValueError('columnMeaningEnabled requires both row model flags')
    if config.get('csvReaderProofsEnabled') and not (config.get('rowModelEnabled') and config.get('rowModelV2Enabled')):
        raise ValueError('csvReaderProofsEnabled requires both row model flags')
    if config.get('csvExternalDiscoveryV2Enabled') and 'meaningVerification' not in config:
        raise ValueError('csvExternalDiscoveryV2Enabled requires meaningVerification')
    if 'meaningVerification' in config:
        fields += ' meaningVerification'
        peer = config['meaningVerification']
        if not (config.get('rowModelEnabled') and config.get('rowModelV2Enabled')
                and exact(peer, 'endpoint tokenFile receiptKeyFile')
                and all(isinstance(peer[k], str) and Path(peer[k]).is_absolute()
                        for k in ('tokenFile', 'receiptKeyFile')) and peer['tokenFile'] != peer['receiptKeyFile']):
            raise ValueError('invalid meaningVerification')
    key_names = ('startKey', 'bindingKey', 'semanticReadKey', 'semanticDiscoveryKey')
    fields += ''.join(f' {name}{suffix}' for name in key_names
                      for suffix in ('File', 'Env') if name + suffix in config)
    if not (exact(config, fields) or exact(config, fields + ' store')):
        raise ValueError('closed installation profile required')
    skew = positive_int(config, 'clockSkewMs', 100, 10_000)
    probe = None
    holdover_ms = 0
    if local:
        source = config['localClock']
        if not (exact(source, 'mode maxErrorMs') or exact(source, 'mode maxErrorMs holdoverMs')):
            raise ValueError('invalid localClock')
        if source['mode'] != 'linux-adjtimex':
            raise ValueError('invalid localClock')
        if 'holdoverMs' in source:
            holdover_ms = positive_int(source, 'holdoverMs', 0, 30000)
        probe = partial(discipline, positive_int(source, 'maxErrorMs', 1, skew))
    if not all(identity_value(config[k]) for k in ('installationId', 'issuer', 'audience', 'workload')):
        raise ValueError('installation identities required')
    keys = []
    for name in key_names:
        file_key, env_key = name + 'File', name + 'Env'
        if file_key in config and (not isinstance(config[file_key], str) or not Path(config[file_key]).is_absolute()):
            raise ValueError(f'invalid {file_key}')
        keys.append(signing_key(credential(config, file_key, env_key)))
    if len(set(keys)) != len(keys):
        raise ValueError('signing keys must be independent')
    listener = config['listen']
    if (not exact(listener, 'host port caFile certFile keyFile mcpCertSha256 humanRelayCertSha256')
            or not identity_value(listener['host']) or not hash_ref(listener['mcpCertSha256'])
            or not hash_ref(listener['humanRelayCertSha256']) or listener['mcpCertSha256'] == listener['humanRelayCertSha256']):
        raise ValueError('distinct pinned MCP and HUMAN relay certificates required')
    port = positive_int(listener, 'port', 1, 65535)
    timeout = positive_int(config, 'timeoutSeconds', 1, 10)
    capacity = positive_int(config, 'dispatchCapacity', 1, 64)
    settings = SimpleNamespace(contract=config['contract'], installation=config['installationId'],
                               row_model_enabled=config.get('rowModelEnabled', False),
                               row_model_v2_enabled=config.get('rowModelV2Enabled', False),
                               column_meaning=config.get('columnMeaningEnabled', False),
                               csv_external_discovery_v2=config.get('csvExternalDiscoveryV2Enabled', False),
                               csv_reader_proofs=config.get('csvReaderProofsEnabled', False),
                               issuer=config['issuer'], audience=config['audience'], workload=config['workload'],
                               start_key=keys[0], binding_key=keys[1],
                               owner_keys={'read': keys[2], 'discovery': keys[3]},
                               max_result_bytes=positive_int(config, 'maxResultBytes', 1, 264192))
    if 'meaningVerification' in config:
        key = signing_key(credential(peer, 'receiptKeyFile', 'receiptKeyEnv'))
        if key in keys:
            raise ValueError('signing keys must be independent')
        settings.meaning = SimpleNamespace(client=HTTPS(peer['endpoint'], timeout, origin=True),
                                           key=key, token_file=peer['tokenFile'])
    audit = BatchMandateAudit(config['store'], settings.installation) if 'store' in config else None
    api = BatchMandates(settings, audit, Authorization(config['authorization'], timeout),
                        None if local else HTTPS(config['rights'], timeout), HTTPS(config['mcpState'], timeout),
                        HTTPS(config['semantic'], SEMANTIC_READ_SECONDS, origin=True),
                        Clock(skew, synchronized=probe, holdover_ms=holdover_ms))
    server = Listener((listener['host'], port), api, tls_context(listener, server=True),
                      {listener['mcpCertSha256']: 'mcp', listener['humanRelayCertSha256']: 'human'}, timeout, capacity)
    return server, positive_int(config, 'readinessSeconds', 1, 300)


def monitor_readiness(server, interval, stop):
    paused = False
    while not stop.is_set():
        try:
            api = server.api
            started = api.clock.begin_probe()
            api.authorization.reachable()
            if local_profile(api.config):
                # MCP only attests real work. Never synthesize a job or send
                # the v2 rights-only action=clock to the evidence endpoint.
                api.clock.checked()
                api.mcp_state.reachable()
                api.clock.checked()
                api.clock.confirm_probe(started)
            else:
                api.clock.evidence(api.receipt_context, dict(action='clock', installation=api.config.installation))
        except (Denied, OSError):
            if not paused:
                LOG.warning('ANALYSIS_DEPENDENCY_READINESS_UNVERIFIED')
            paused = True
            server.ready_until = 0
        else:
            paused = False
            server.ready_until = api.clock.monotonic() + 2000 * interval
        stop.wait(interval)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=Path, required=True)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    server, interval = application(parse(args.profile.read_bytes()))
    stop = threading.Event()
    thread = threading.Thread(target=monitor_readiness, args=(server, interval, stop), daemon=True)
    with server:
        thread.start()
        try:
            server.serve_forever()
        finally:
            stop.set()
            thread.join()


if __name__ == '__main__':
    main()
