"""Add the governed point lookup for UDP handoff outcomes."""
import copy

from tools.r2b_limits import rate_limit_profile


ROUTE_ID = 'r2b-udp-handoff-outcome-read'
PATH_PREFIX = '/api/internal/v1/handoffs/'
SCOPE = 'udp.candidate.write'
RATE_CLASS = 'r2bHandoffOutcomeRead'


def outcome_resource(installation, predecessor):
    # Reuse the R2B write route's verified bearer, trusted headers and UDP binding.
    write, = (item['body'] for item in predecessor if item['id'] == 'r4a-udp-runtime-handoff-write')
    body = copy.deepcopy(write)
    body.update(name=ROUTE_ID, uri=PATH_PREFIX + '*', methods=['GET'], status=1,
                vars=[['uri', '~~', '^' + PATH_PREFIX + r'(?!outcomes$)[^/;]+$']])
    # Both readers accept api:<sha256>. Reserve the private host for v2,
    # including malformed IDs that must never fall back to the R2B guard.
    for item in predecessor:
        if item['id'] == 'row-model-handoff-read':
            body['vars'].append(['host', '~=', item['body']['host']])
    labels = body['labels']
    labels.pop('ouf-udp-workload', None)
    labels['ouf-ingestion-workload'] = installation('iam.workloadClients.ingestion')
    plugins = body['plugins']
    plugins.pop('proxy-rewrite')
    plugins['openid-connect']['required_scopes'] = [SCOPE]
    plugins['client-control']['max_body_size'] = 1024
    # Charge the isolated read quota only after workload admission in access.
    plugins['limit-count'] = dict(rate_limit_profile(RATE_CLASS),
                                  _meta={'priority': -2001}, allow_degradation=False)
    return {'kind': 'routes', 'id': ROUTE_ID, 'body': body}
