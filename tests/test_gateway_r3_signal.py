import json
import os
import shlex
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from configparser import ConfigParser
from contextlib import redirect_stdout
from dataclasses import replace
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tools import gateway_operational_collector as collector
from tools import gateway_r3_alerts
from tools.operational_alert_outbox import AlertBlocked, AlertDestination, AlertOutcome
from tools.operational_incidents import SQLiteOperationalIncidentStore


def health(now, *, ready=True, decision='OPERATE', sequence=3):
    return {
        'schema': 'ouf.semantic-provider-r3-health.v1',
        'checkedAt': now,
        'head': {'decision': decision, 'sequence': sequence},
        'supervisor': {'unitActive': True, 'state': 'ACTIVE', 'reason': None,
                       'updatedAt': now, 'activationsLastHour': 0},
        'lease': {'state': 'LEASE_READY', 'leaseAuthorized': ready},
        'roles': {
            role: {'epoch': 3, 'state': 'STARTED' if ready else 'DELETED', 'failure': None,
                   'live': ready, 'previousState': None, 'dockerRunning': ready, 'denials': []}
            for role in ('adapter', 'southbound')
        },
        'readError': None,
    }


class FakeTransport:
    transport_ref = 'transport://test-only'

    def __init__(self, store):
        self.store = store
        self.calls = []
        self.outcomes = {}

    def send(self, payload, recipient, secret_ref, delivery_ref, timeout):
        assert not self.store.db.in_transaction
        self.calls.append((payload, recipient, secret_ref, delivery_ref, timeout))
        return self.outcomes.get(recipient, AlertOutcome('ACCEPTED', 'receipt://test-only'))


class GatewayR3Test(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.args = collector.parser().parse_args([
            'semantic-provider', '--store', str(Path(self.directory.name) / 'gateway.sqlite'),
            '--status', str(Path(self.directory.name) / 'status.json'),
        ])
        self.now = 1795900000
        self.store = self.open_store()
        self.addCleanup(lambda: self.store.close())
        self.primary = self.destination('primary')
        self.deputy = self.destination('deputy')
        self.denied = set()
        self.policy = 'r3-fixture-v1'

    def open_store(self):
        return SQLiteOperationalIncidentStore(self.args.store, clock=lambda: datetime.fromtimestamp(self.now, timezone.utc))

    def sample(self, status):
        # The production reader's POSIX custody checks are exercised separately.
        self.args.status.write_text(json.dumps(status), encoding='ascii')
        with patch.object(collector, '_read_custodied_status', side_effect=lambda path, **_: json.loads(path.read_text())):
            return self.args.run(self.args, now=self.now)

    def outage(self):
        return self.store.incident_for_key(collector.SEMANTIC_DOWN_KEY)

    def observation_failure(self):
        return self.store.incident_for_key(collector.SEMANTIC_STATUS_KEY)

    def destination(self, role):
        return AlertDestination(f'destination://test-{role}', f'recipient://test-{role}', FakeTransport.transport_ref,
                                'secret://test-only', 'r3-fixture-v1', 'WARNING')

    def authorize(self, action, resource):
        self.assertFalse(self.store.db.in_transaction)
        return {'allowed': (action, resource['destinationRef']) not in self.denied,
                'resource': resource, 'decisionRef': 'fixture-decision', 'policyRef': self.policy,
                'principal': 'fixture-actor', 'actor': 'HUMAN' if action == 'CONFIGURE' else 'SERVICE',
                'tenant': 'fixture-tenant'}

    def alerts(self, *, deputy=None):
        return gateway_r3_alerts.GatewayR3Alerts(
            self.store, primary=self.primary, deputy=deputy or self.deputy, authorize=self.authorize)

    def test_outage_escalation_and_recovery_keep_one_episode_across_restart(self):
        self.assertEqual(self.sample(health(self.now)), 0)
        self.assertIsNone(self.outage())
        self.now += 300
        down = health(self.now, ready=False)
        self.assertEqual(self.sample(down), 2)
        incident = self.outage()
        self.assertEqual(incident.event_type, 'SEMANTIC_PROVIDER_R3_STOPPED')
        self.assertEqual(incident.severity, 'WARNING')
        self.assertEqual(self.sample(down), 2)
        self.assertEqual(self.outage().occurrence_count, 1)
        self.store.close()
        self.store = self.open_store()

        self.now += 899
        self.assertEqual(self.sample(health(self.now, ready=False)), 2)
        self.assertEqual(self.outage().severity, 'WARNING')
        self.now += 1
        self.assertEqual(self.sample(health(self.now, ready=False)), 2)
        self.assertEqual(self.outage().severity, 'CRITICAL')
        self.assertEqual(self.outage().first_seen_at, incident.first_seen_at)
        self.now += 6 * 3600
        self.assertEqual(self.sample(health(self.now, ready=False)), 2)
        self.assertEqual(self.outage().severity, 'CRITICAL')
        self.assertEqual(datetime.fromisoformat(self.outage().last_seen_at.replace('Z', '+00:00')).timestamp(), self.now)

        self.now += 300
        self.assertEqual(self.sample(health(self.now)), 0)
        self.assertEqual(self.outage().incident_id, incident.incident_id)
        self.assertEqual(self.outage().lifecycle_state, 'RESOLVED')
        self.now += 300
        self.assertEqual(self.sample(health(self.now, ready=False)), 2)
        self.assertNotEqual(self.outage().incident_id, incident.incident_id)
        self.assertEqual(self.outage().severity, 'WARNING')
        self.assertEqual(self.store.collector_freshness(60), {'APISIX': False, 'ETCD': False})

    def test_failed_stale_and_replayed_evidence_cannot_close_outage(self):
        self.assertEqual(self.sample(health(self.now, ready=False)), 2)
        original = self.outage()
        self.now += 300
        status = health(self.now)
        status['readError'] = 'SYNTHETIC_PRIVATE_VALUE'
        self.assertEqual(self.sample(status), 2)
        failed = self.observation_failure()
        self.assertEqual(failed.error_code, 'SEMANTIC_PROVIDER_R3_STATUS_UNAVAILABLE')
        self.assertNotIn(status['readError'], json.dumps([failed.__dict__, self.outage().__dict__]))
        self.assertEqual(self.sample(health(self.now - 1)), 2)
        self.assertEqual(self.outage(), original)
        self.now += collector.SEMANTIC_MAX_AGE + 1
        self.assertEqual(self.sample(health(self.now - collector.SEMANTIC_MAX_AGE - 1, decision='STOP', sequence=4)), 2)
        self.assertEqual(self.observation_failure().event_type, 'SEMANTIC_PROVIDER_R3_SILENT')
        self.assertEqual(self.observation_failure().incident_id, failed.incident_id)
        self.assertEqual(self.sample(health(self.now, decision='STOP', sequence=2)), 2)
        self.assertEqual(self.observation_failure().event_type, 'SEMANTIC_PROVIDER_R3_INTEGRITY_UNPROVEN')
        self.assertEqual(self.outage(), original)
        self.now += 300
        self.assertEqual(self.sample(health(self.now, decision='STOP', sequence=4)), 0)
        self.assertEqual(self.outage().incident_id, original.incident_id)
        self.assertIn('verified STOP', self.outage().impact_summary)
        self.now += 300
        self.assertEqual(self.sample(health(self.now, decision='OPERATE', sequence=3)), 2)
        self.assertEqual(self.outage().lifecycle_state, 'RESOLVED')

    def test_inconsistent_or_unbounded_observation_preserves_incident(self):
        self.sample(health(self.now, ready=False))
        original = self.outage()
        for change in (
            lambda s: s.update(checkedAt=True),
            lambda s: s.update(checkedAt=self.now + collector.SEMANTIC_CLOCK_SKEW + 1),
            lambda s: s.update(payload='SYNTHETIC_PRIVATE_VALUE'),
            lambda s: s['head'].update(decision='UNPROVEN', sequence=None),
            lambda s: s['head'].update(decision='STOP', sequence=None),
            lambda s: s['supervisor'].update(reason='CONFIGURATION_DRIFT'),
            lambda s: s['roles']['adapter'].update(denials=[{'mode': 'prepare', 'reason': 'X', 'at': 0}] * 5),
        ):
            with self.subTest(change=change):
                self.now += 300
                status = health(self.now)
                change(status)
                self.assertEqual(self.sample(status), 2)
                self.assertEqual(self.outage(), original)
                self.assertEqual(self.observation_failure().lifecycle_state, 'OPEN')

    def test_lease_and_current_role_denial_are_folded_into_the_outage(self):
        status = health(self.now)
        status['lease']['leaseAuthorized'] = False
        self.assertEqual(self.sample(status), 2)
        first = self.outage()
        self.assertEqual(first.event_type, 'SEMANTIC_PROVIDER_R3_DOWN')
        self.now += 300
        status = health(self.now)
        status['roles']['adapter']['denials'].append({'mode': 'prepare', 'reason': 'SYNTHETIC_PRIVATE_VALUE', 'at': self.now})
        self.assertEqual(self.sample(status), 2)
        self.assertEqual(self.outage().incident_id, first.incident_id)
        self.assertEqual(self.outage().severity, 'CRITICAL')
        self.assertNotIn('SYNTHETIC_PRIVATE_VALUE', str(self.outage()))
        self.assertEqual(len(self.store.list_incidents()), 1)

    def test_r3_alerts_for_both_installation_roles_and_same_episode_recovery(self):
        alerts = self.alerts()
        alerts.configure()
        self.store.open_incident(dedup_key='gateway:unrelated', event_type='UNRELATED', severity='CRITICAL',
                                 error_code='SYNTHETIC_UNRELATED', impact_summary='Unrelated incident.')
        transport = FakeTransport(self.store)
        channels = {transport.transport_ref: transport}
        self.sample(health(self.now, ready=False))
        for result in alerts.run_once(channels).values():
            self.assertEqual(result['status'], 'ACCEPTED')
            self.assertFalse(result['humanReadProven'])
        self.assertEqual(self.outage().lifecycle_state, 'OPEN')
        first = self.outage().incident_id
        self.assertEqual({call[1] for call in transport.calls}, {self.primary.recipient_ref, self.deputy.recipient_ref})
        for payload, recipient, secret_ref, _, timeout in transport.calls:
            self.assertEqual(payload['incidentRef'], first)
            self.assertEqual(payload['phase'], 'PROBLEM')
            self.assertNotIn(recipient, json.dumps(payload))
            self.assertNotIn(secret_ref, json.dumps(payload))
            self.assertEqual(timeout, 5)
        alerts.run_once(channels)
        self.assertEqual(len(transport.calls), 2)
        self.now += 900
        self.sample(health(self.now, ready=False))
        alerts.run_once(channels)
        self.assertEqual([call[0]['phase'] for call in transport.calls[2:]], ['CRITICAL', 'CRITICAL'])
        self.now += 300
        self.sample(health(self.now))
        self.now += 300
        self.sample(health(self.now, ready=False))
        self.assertNotEqual(self.outage().incident_id, first)
        alerts.run_once(channels)
        alerts.run_once(channels)
        recovery = [call[0] for call in transport.calls if call[0]['phase'] == 'RECOVERY']
        self.assertEqual([payload['incidentRef'] for payload in recovery], [first, first])

    def test_timer_starts_dispatcher_against_probe_store_for_both_roles(self):
        root = Path(__file__).resolve().parents[1] / 'ops' / 'systemd'

        def unit(name):
            config = ConfigParser(interpolation=None)
            with (root / name).open(encoding='utf-8') as source:
                config.read_file(source)
            return config

        timer = unit('ouf-gateway-semantic-provider-probe.timer')
        probe_name = timer['Timer']['Unit']
        probe = unit(probe_name)
        alert_name = 'ouf-gateway-semantic-provider-alerts.service'
        self.assertIn(alert_name, probe['Unit']['Wants'].split())
        dispatcher = unit(alert_name)
        self.assertIn(probe_name, dispatcher['Unit']['After'].split())
        command = shlex.split(dispatcher['Service']['ExecStart'])
        probe_command = shlex.split(probe['Service']['ExecStart'])
        self.assertEqual(command[1:3], ['-m', 'tools.gateway_r3_alerts'])
        self.assertEqual(command[3:], ['--store', probe_command[probe_command.index('--store') + 1]])

        self.alerts().configure()
        self.sample(health(self.now, ready=False))
        transport = FakeTransport(self.store)
        runtime = SimpleNamespace(bindings=lambda: (self.primary, self.deputy, self.authorize,
                                                    {transport.transport_ref: transport}))
        with patch.dict(sys.modules, {'fixture_r3_runtime': runtime}), patch.dict(
                os.environ, {'OUF_GATEWAY_R3_ALERT_RUNTIME': 'fixture_r3_runtime:bindings'}), redirect_stdout(StringIO()):
            self.assertEqual(gateway_r3_alerts.main([command[3], str(self.args.store)]), 0)
        self.assertEqual([(call[1], call[0]['incidentRef']) for call in transport.calls],
                         [(role.recipient_ref, self.outage().incident_id) for role in (self.primary, self.deputy)])

    def test_closed_outage_is_dispatched_from_history_when_first_run_is_late(self):
        self.alerts().configure()
        self.sample(health(self.now, ready=False))
        first = self.outage().incident_id
        self.now += 300
        self.sample(health(self.now))
        self.now += 300
        self.sample(health(self.now, ready=False))
        second = self.outage().incident_id
        self.now += 300
        self.sample(health(self.now))
        self.assertNotEqual(first, second)
        with self.assertRaises(KeyError):
            self.store.get(first)

        transport = FakeTransport(self.store)
        channels = {transport.transport_ref: transport}
        self.alerts().run_once(channels)
        self.store.close()
        self.store = transport.store = self.open_store()
        for _ in range(4):
            self.alerts().run_once(channels)

        for role in (self.primary, self.deputy):
            calls = [(payload['incidentRef'], payload['phase'], payload['impactSummary'])
                     for payload, recipient, *_ in transport.calls if recipient == role.recipient_ref]
            self.assertCountEqual(calls, [(incident, phase, summary) for incident in (first, second)
                                         for phase, summary in (
                                             ('PROBLEM', collector.SEMANTIC_EVENTS['STOPPED']),
                                             ('RECOVERY', self.outage().impact_summary))])
        self.assertEqual(self.outage().lifecycle_state, 'RESOLVED')

    def test_alert_failure_revocation_and_restart_preserve_role_independence(self):
        self.alerts().configure()
        self.sample(health(self.now, ready=False))
        transport = FakeTransport(self.store)
        transport.outcomes[self.primary.recipient_ref] = AlertOutcome('TRANSIENT_NOT_ACCEPTED', retry_after_seconds=3600)
        channels = {transport.transport_ref: transport}
        initial = self.alerts().run_once(channels)
        self.assertEqual(initial['primary']['status'], 'PENDING')
        self.assertEqual(initial['deputy']['status'], 'ACCEPTED')
        primary_ref = transport.calls[0][3]
        self.store.close()
        self.store = transport.store = self.open_store()
        self.now += 3599
        self.assertEqual(self.alerts().run_once(channels)['primary']['providerCalls'], 0)
        self.now += 1
        self.denied.add(('DISPATCH', self.primary.destination_ref))
        self.assertEqual(self.alerts().run_once(channels)['primary']['status'], 'ALERT_OWNER_AUTHORIZATION_DENIED')
        self.assertEqual(len(transport.calls), 2)
        self.denied.clear()
        self.policy = 'different-policy'
        self.assertEqual(self.alerts().run_once(channels)['primary']['status'], 'ALERT_DESTINATION_POLICY_UNPROVEN')
        self.policy = 'r3-fixture-v1'
        self.assertEqual(self.alerts().run_once(channels)['primary']['status'], 'PENDING')
        self.assertEqual(transport.calls[-1][3], primary_ref)
        self.now += 24 * 3600
        self.assertEqual(self.alerts().run_once(channels)['primary']['providerCalls'], 0)
        delivery = self.store.db.execute('select state,total_attempts from gateway_alert_delivery where delivery_id=?', (primary_ref,)).fetchone()
        self.assertEqual(tuple(delivery), ('EXHAUSTED', 2))
        self.assertEqual(self.outage().lifecycle_state, 'OPEN')

    def test_configuration_is_atomic_and_requires_distinct_recipients(self):
        transport = FakeTransport(self.store)
        channels = {transport.transport_ref: transport}
        self.assertEqual(self.alerts().run_once(channels)['primary']['status'], 'ALERT_DESTINATION_UNCONFIGURED')
        self.denied.add(('CONFIGURE', self.deputy.destination_ref))
        with self.assertRaises(AlertBlocked):
            self.alerts().configure()
        self.assertEqual(self.store.db.execute('select count(*) from gateway_alert_destination').fetchone()[0], 0)
        with self.assertRaises(AlertBlocked):
            self.alerts(deputy=replace(self.deputy, recipient_ref=self.primary.recipient_ref))
        self.assertFalse(transport.calls)

    def test_owner_write_and_sample_checkpoint_rollback_together(self):
        status = health(self.now, ready=False)
        original_open = SQLiteOperationalIncidentStore.open_incident

        def fail_after_owner_write(store, **kwargs):
            original_open(store, **kwargs)
            raise RuntimeError('synthetic failure before commit')

        with patch.object(SQLiteOperationalIncidentStore, 'open_incident', fail_after_owner_write):
            with self.assertRaises(RuntimeError):
                self.sample(status)
        self.assertIsNone(self.outage())
        self.assertEqual(self.store.db.execute('select count(*) from gateway_incident_transition').fetchone()[0], 0)
        self.assertEqual(self.sample(status), 2)
        self.assertEqual(self.outage().occurrence_count, 1)

    def test_concurrent_probes_publish_same_observation_once(self):
        status = health(self.now, ready=False)
        with patch.object(collector, 'read_semantic_status', return_value=status):
            with ThreadPoolExecutor(max_workers=2) as workers:
                probes = [workers.submit(self.args.run, self.args, now=self.now) for _ in range(2)]
                self.assertEqual([probe.result(timeout=10) for probe in probes], [2, 2])
        self.assertEqual(self.outage().occurrence_count, 1)
        self.assertEqual(self.store.db.execute('select count(*) from gateway_incident_transition').fetchone()[0], 1)

    def test_critical_observation_gap_is_sticky_until_new_verified_evidence(self):
        healthy = health(self.now)
        self.assertEqual(self.sample(healthy), 0)
        self.now += collector.SEMANTIC_MAX_AGE + 1
        self.assertEqual(self.sample(healthy), 2)
        original = self.observation_failure()
        self.assertEqual(original.severity, 'CRITICAL')
        invalid = health(self.now)
        invalid['readError'] = 'SYNTHETIC_PRIVATE_VALUE'
        self.assertEqual(self.sample(invalid), 2)
        self.assertEqual(self.observation_failure().severity, 'CRITICAL')
        self.assertEqual(self.sample(health(self.now)), 2)
        self.now += 300
        self.assertEqual(self.sample(health(self.now)), 0)
        self.assertEqual(self.observation_failure().incident_id, original.incident_id)
        self.assertEqual(self.observation_failure().lifecycle_state, 'RESOLVED')


@unittest.skipUnless(hasattr(os, 'O_NOFOLLOW') and hasattr(os, 'getuid'), 'Linux POSIX custody required')
class StatusCustodyTest(unittest.TestCase):
    def test_bounded_status_reader_rejects_untrusted_files_and_malformed_json(self):
        # Unlike /tmp, the checkout has no world-writable parent on Linux CI.
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as directory:
            path = Path(directory) / 'status.json'
            owner = (os.getuid(), os.getgid())
            good = health(1795900000)
            raw = json.dumps(good).encode()
            path.write_bytes(raw)
            path.chmod(0o600)
            self.assertEqual(collector.read_semantic_status(path, owner=owner), good)
            path.chmod(0o644)
            with self.assertRaises(collector.SemanticStatusUnavailable):
                collector.read_semantic_status(path, owner=owner)
            path.chmod(0o600)
            for bad in (raw.replace(b'"readError": null', b'"readError": null,"readError": null'),
                        raw.replace(b'1795900000', b'NaN'), raw + b' ' * collector.SEMANTIC_STATUS_LIMIT):
                path.write_bytes(bad)
                with self.assertRaises(collector.SemanticStatusUnavailable):
                    collector.read_semantic_status(path, owner=owner)
            path.write_bytes(raw)
            link = path.with_name('link.json')
            link.symlink_to(path)
            with self.assertRaises(collector.SemanticStatusUnavailable):
                collector.read_semantic_status(link, owner=owner)
            link.unlink()
            os.link(path, link)
            with self.assertRaises(collector.SemanticStatusUnavailable):
                collector.read_semantic_status(path, owner=owner)
