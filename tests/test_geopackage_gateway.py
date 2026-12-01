"""F3 review requests against the MCP contract and the released Gateway schema."""
import copy
import json

import pytest
from jsonschema import Draft7Validator, Draft202012Validator, FormatChecker

from tests.extraction_unit_cases import CONTRACT, UNIT
from tests.test_execute_delegation import Denied
from tests.test_onboarding_review import execute, execution_proposal, request
from tools.materialize_onboarding_review import review_schema
from tools.mcp_dispatch_contract import capability_contracts

REVIEW = 'ouf.managed-source.onboarding.review.prepare'
GEOMETRY = 'http://www.opengis.net/ont/geosparql#geoJSONLiteral'


def spatial_review():
    arguments = request()['Arguments']
    arguments['unitProfileRef'] = dict(UNIT, unitRef='layer:0')
    proposal = arguments['executionProposal'] = dict(execution_proposal('string'), contract=CONTRACT)
    udp = proposal['udp']
    materialized = udp['materialization']['properties'][0]
    field = 'urn:fixture:geometria'
    materialized.update(sourceField=field, propertyIri=field, datatype=GEOMETRY)
    udp['spatial'] = {
        'policyRef': 'urn:fixture:policy',
        'relationships': [],
        'geometry': {
            'sourceField': field,
            'expectedSourceCrs': 'EPSG:4326',
            'canonicalSrid': 4326,
            'normalizationVersion': '1',
            'accessLabel': 'OPEN',
            'crsPolicy': {'sourceAxisOrder': 'XY', 'mismatchAction': 'REJECT'},
        },
    }
    return arguments


def reviewed_conversion():
    arguments = spatial_review()
    geometry = arguments['executionProposal']['udp']['spatial']['geometry']
    geometry.update(expectedSourceCrs='EPSG:3004', canonicalSrid=25833, geometryRole='FOOTPRINT')
    points = [{'sourceX': x, 'sourceY': 0, 'targetX': x, 'targetY': 0, 'tolerance': 1} for x in (0, 1)]
    source = {
        'operationId': 'urn:fixture:conversione',
        'sourceSrid': 3004,
        'targetSrid': 25833,
        'pipeline': '+proj=pipeline +step +proj=noop',
        'projVersion': 'fixture',
        'accuracyMeters': None,
        'accuracyStatement': 'Accuratezza della fixture',
        'sourceBounds': [0, 0, 2, 2],
        'controlPoints': points,
        'requiredGrids': {'griglia.gsb': 'a' * 64},
        'resourceVersion': 'sha256:' + 'b' * 64,
    }
    geometry['crsPolicy'].update(
        mismatchAction='CONVERT',
        sourceOperation=source,
        servingOperation=dict(source, sourceSrid=25833, targetSrid=4326, requiredGrids={}, resourceVersion=None),
    )
    return arguments


def spatial_review_cases():
    yield 'rifiuto-crs', spatial_review(), True
    yield 'conversione', reviewed_conversion(), True

    arguments = spatial_review()
    del arguments['executionProposal']
    yield 'sola-richiesta-revisione', arguments, True

    arguments = spatial_review()
    arguments['executionProposal'] = execution_proposal('string')
    yield 'proposta-storica-per-layer', arguments, False

    arguments = spatial_review()
    del arguments['executionProposal']['udp']['spatial']
    yield 'layer-senza-spatial', arguments, False

    arguments = spatial_review()
    del arguments['unitProfileRef']
    yield 'spatial-senza-layer', arguments, False

    arguments = spatial_review()
    arguments['unitProfileRef'] = UNIT
    yield 'spatial-per-foglio', arguments, False

    arguments = spatial_review()
    arguments['unitProfileRef'] = UNIT
    del arguments['executionProposal']['udp']['spatial']
    yield 'datatype-geometrico-per-foglio', arguments, False

    for name, path, field, value in [
        ('campo-spatial-estraneo', (), 'extra', True),
        ('campo-geometria-estraneo', ('geometry',), 'extra', True),
        ('campo-policy-estraneo', ('geometry', 'crsPolicy'), 'extra', True),
        ('relazioni-non-vuote', (), 'relationships', [{}]),
        ('proprieta-senza-iri', ('geometry',), 'sourceField', 'geom'),
        ('crs-non-valido', ('geometry',), 'expectedSourceCrs', 'EPSG:0'),
        ('srid-fuori-intervallo', ('geometry',), 'canonicalSrid', 1000000),
        ('ordine-assi-non-valido', ('geometry', 'crsPolicy'), 'sourceAxisOrder', 'XZ'),
        ('decisione-crs-non-valida', ('geometry', 'crsPolicy'), 'mismatchAction', 'IGNORE'),
        ('operazione-aperta', ('geometry', 'crsPolicy'), 'sourceOperation', {'extra': True}),
    ]:
        arguments = spatial_review()
        target = arguments['executionProposal']['udp']['spatial']
        for key in path:
            target = target[key]
        target[field] = value
        yield name, arguments, False

    arguments = reviewed_conversion()
    policy = arguments['executionProposal']['udp']['spatial']['geometry']['crsPolicy']
    del policy['sourceOperation']['resourceVersion']
    yield 'grigliato-senza-versione', arguments, False


@pytest.mark.parametrize('name,arguments,valid', list(spatial_review_cases()), ids=lambda value: value if isinstance(value, str) else None)
def test_spatial_review_contract(name, arguments, valid):
    proposal = capability_contracts()[REVIEW]['inputSchema']
    envelope = dict(request(), Arguments=arguments)
    assert Draft202012Validator(proposal, format_checker=FormatChecker()).is_valid(arguments) == valid, name
    assert Draft7Validator(review_schema('review-prepare'), format_checker=FormatChecker()).is_valid(envelope) == valid, name
    if valid:
        assert json.loads(execute('review-prepare', body=envelope).body) == envelope


def test_gateway_distinguishes_empty_relationships_array_from_object():
    envelope = dict(request(), Arguments=spatial_review())
    invalid = copy.deepcopy(envelope)
    invalid['Arguments']['executionProposal']['udp']['spatial']['relationships'] = {}
    with pytest.raises(Denied, match='400'):
        execute('review-prepare', body=invalid)


@pytest.mark.parametrize('key', ['sourceOperation', 'servingOperation'])
def test_gateway_distinguishes_empty_grid_map_from_array(key):
    envelope = dict(request(), Arguments=reviewed_conversion())
    policy = envelope['Arguments']['executionProposal']['udp']['spatial']['geometry']['crsPolicy']
    policy[key]['requiredGrids'] = []
    with pytest.raises(Denied, match='400'):
        execute('review-prepare', body=envelope)
