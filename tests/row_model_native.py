"""Opt-in client for the isolated 37 fixture. No defaults, redirects, retries or credential output."""
import argparse
from hashlib import sha256
import http.client
from http.cookies import SimpleCookie
import json
from pathlib import Path
import ssl
from time import perf_counter
from urllib.parse import urlsplit


MIB = 1 << 20
SIZES = {'below': MIB-1, 'exact': MIB, 'above': MIB+1}
CASES = ('anonymous', 'status', 'catalog', 'untrusted', 'crossed', 'tampered', 'expired', 'rate',
         'below', 'exact', 'above', 'csrf-invalid', 'csrf-legacy', 'csrf-valid')


def require(condition):
    if not condition:
        raise ValueError('native qualification failed')


XSRF = '__Host-OUF-SEM-XSRF'


def issue_cookie(url, vector, headers, context, timeout):
    """Use only the trusted issuer on the retry origin. Never persist its cookie."""
    issuer = urlsplit(vector['issueUrl'])
    require(issuer.scheme == url.scheme and issuer.netloc == url.netloc and issuer.path.startswith('/')
            and not issuer.query and not issuer.fragment and not url.query)
    require('cookie' not in headers and 'x-xsrf-token' not in headers and 'x-csrf-token' not in headers
            and headers.get('authorization', '').startswith('Bearer '))
    conn = http.client.HTTPSConnection(issuer.hostname, issuer.port, context=context, timeout=timeout)
    try:
        conn.request('GET', issuer.path, headers={'Authorization': headers['authorization']})
        with conn.getresponse() as response:
            require(response.status in (200, 204))
            issued = []
            for name, value in response.getheaders():
                if name.lower() == 'set-cookie':
                    cookie = SimpleCookie(value)
                    if XSRF in cookie:
                        issued.append(cookie[XSRF])
            require(len(issued) == 1)
            token, = issued
            require(token['secure'] and token['path'] == '/' and not token['domain'] and token.value)
            return token.value
    finally:
        conn.close()


def call(case, vector, profile, root):
    url = urlsplit(vector['url'])
    require(url.scheme == 'https' and url.hostname and url.port and not url.username
            and not url.password and not url.fragment and url.path.startswith('/'))
    context = ssl.create_default_context(cafile=str(root / profile['ca']))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if 'client' in vector:
        client = profile['clients'][vector['client']]
        context.load_cert_chain(root / client['cert'], root / client['key'])
    headers = json.loads((root / vector['headers']).read_bytes()) if 'headers' in vector else {}
    require(len({key.lower() for key in headers}) == len(headers))
    headers = {key.lower(): value for key, value in headers.items()}
    require(not {'host', 'transfer-encoding', 'content-length'} & headers.keys())
    if case == 'anonymous':
        require(not {'authorization', 'cookie', 'x-ouf-delegation'} & headers.keys())
    if case in ('catalog', 'untrusted', 'crossed', 'expired'):
        require('client' in vector and 'authorization' in headers)
    if case == 'tampered':
        proof = headers['x-ouf-delegation']
        headers['x-ouf-delegation'] = ('a' if proof[0] != 'a' else 'b') + proof[1:]
    if case.startswith('csrf-'):
        token = issue_cookie(url, vector, headers, context, profile['timeoutSeconds'])
        headers['origin'] = 'https://' + url.hostname + ('' if url.port == 443 else ':' + str(url.port))
        headers['cookie'] = XSRF + '=' + token
        headers['x-xsrf-token'] = token + 'x' if case == 'csrf-invalid' else token
        if case == 'csrf-legacy':
            headers['x-csrf-token'] = token
    body = (root / vector['body']).read_bytes() if 'body' in vector else b''
    if case in ('catalog', 'untrusted', 'crossed', 'expired'):
        require(not body)
    conn = http.client.HTTPSConnection(url.hostname, url.port, context=context, timeout=profile['timeoutSeconds'])
    start = perf_counter()
    try:
        conn.request('POST', url.path + ('?' + url.query if url.query else ''), body, headers)
        with conn.getresponse() as response:
            status = response.status
            data = response.read(MIB+1)
            require(len(data) <= MIB)
            if case == 'rate':
                require(response.getheader('Retry-After') == str(vector['retryAfter']))
                require(response.getheader('Content-Type', '').split(';')[0] == 'application/problem+json')
                require(json.loads(data)['status'] == 429)
    except ssl.SSLError as exc:
        # A server verification error, timeout or unrelated reset is not proof of client rejection.
        require(case == 'untrusted' and exc.reason in ('TLSV1_ALERT_UNKNOWN_CA', 'SSLV3_ALERT_BAD_CERTIFICATE',
                                                      'SSLV3_ALERT_CERTIFICATE_UNKNOWN'))
        status, data = 'tls-rejected', b''
    finally:
        conn.close()
    elapsed = round(1000*(perf_counter()-start), 3)
    if case in SIZES:
        # Both endpoints must reject overflow. A truncated 200 is a failure.
        if case == 'above':
            require(status == 413 and len(data) < 65536)
            require(json.loads(data)['code'] == vector['overflowCode'])
        else:
            require(status == 200 and len(data) == SIZES[case])
            require(sha256(data).hexdigest() == vector['sha256'])
    else:
        expected = {'anonymous': [401], 'status': [200], 'catalog': [200],
                    'untrusted': ['tls-rejected', 400, 403], 'tampered': [401, 403],
                    'expired': [401, 403], 'crossed': [403], 'rate': [429], 'csrf-invalid': [403],
                    'csrf-legacy': [403], 'csrf-valid': [204]}
        require(status in expected[case])
    return dict(case=case, status=status, ms=elapsed, bytes=len(data))


def main(path, phase):
    profile = json.loads(path.read_bytes())
    require(profile['isolatedSynthetic'] is True and 0 < profile['timeoutSeconds'] <= 60)
    vectors = profile['phases'][phase]
    names = CASES if phase == 'before' else ('anonymous', 'status', 'catalog', *SIZES)
    require(vectors['anonymous']['url'] == vectors['status']['url'])
    if phase == 'before':
        require(vectors['untrusted']['client'] != vectors['catalog']['client'])
        require(vectors['catalog']['headers'] == vectors['untrusted']['headers'])
        require(vectors['catalog']['url'] == vectors['untrusted']['url'] == vectors['expired']['url'])
        require(vectors['expired']['client'] == vectors['catalog']['client'])
        require(vectors['csrf-invalid'] == vectors['csrf-valid'] == vectors['csrf-legacy'])
        require(vectors['crossed']['client'] not in (vectors['untrusted']['client'], vectors['catalog']['client']))
        require(vectors['crossed'] == dict(vectors['catalog'], client=vectors['crossed']['client']))
    for case in names:
        vector = vectors[case]
        if case in SIZES:
            # Exercise private APISIX and the instrumented MCP reader separately.
            require(vector['private']['url'] != vector['chain']['url'])
            require('client' in vector['private'])
            checks = vector['private'], vector['chain']
        else:
            checks = (vector,)
        for index, check in enumerate(checks):
            try:
                result = call(case, check, profile, path.parent)
                print(json.dumps(dict(result, phase=phase, leg=index)), flush=True)
            except Exception:
                raise SystemExit(f'failed {phase} {case} leg {index}') from None


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--isolated-profile', type=Path, required=True)
    parser.add_argument('--phase', choices=['before', 'after'], required=True)
    args = parser.parse_args()
    main(args.isolated_profile, args.phase)
