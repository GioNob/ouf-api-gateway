"""Gateway host entry point for D-061 R3 alerts.

Installation supplies two governed destinations and calls configure() with
HUMAN authority. For scheduled dispatch, the installation sets
OUF_GATEWAY_R3_ALERT_RUNTIME to an installed module:factory in the systemd
environment file. The zero-argument factory returns (primary, deputy,
authorize, transports) with current owner-local authorization and qualified
transports keyed by their installation references. Both operations use the
same incident database as the Gateway collector.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Mapping
from importlib import import_module
from pathlib import Path

from tools.gateway_operational_collector import SEMANTIC_INCIDENT_KEYS
from tools.operational_alert_outbox import AlertBlocked, AlertDestination, AlertOutbox
from tools.operational_incidents import SQLiteOperationalIncidentStore


class GatewayR3Alerts:
    def __init__(self, store, *, primary: AlertDestination, deputy: AlertDestination, authorize):
        if (not isinstance(primary, AlertDestination) or not isinstance(deputy, AlertDestination)
                or primary.destination_ref == deputy.destination_ref or primary.recipient_ref == deputy.recipient_ref):
            raise AlertBlocked('R3_ALERT_DISTINCT_DESTINATIONS_REQUIRED')
        self.destinations = (('primary', primary), ('deputy', deputy))
        self.outbox = AlertOutbox(store, authorize)

    def configure(self):
        self.outbox.configure_destinations(tuple(destination for _, destination in self.destinations))

    def run_once(self, transports):
        """Reconcile each role and attempt at most one delivery per role."""
        results = {}
        for role, destination in self.destinations:
            try:
                self.outbox.require_configured(destination)
            except AlertBlocked as error:
                results[role] = {'status': str(error), 'providerCalls': 0}
        if results:
            # Treat the pair as one installation configuration. No partial activation.
            for role, _ in self.destinations:
                results.setdefault(role, {'status': 'R3_ALERT_CONFIGURATION_INCOMPLETE', 'providerCalls': 0})
            return results

        for role, destination in self.destinations:
            ref = destination.destination_ref
            reconciliation_status = 'COMPLETE'
            try:
                reconciliation = self.outbox.reconcile_collector_incidents(ref, SEMANTIC_INCIDENT_KEYS)
                if reconciliation['ownerTransitionsPending']:
                    reconciliation_status = 'PENDING'
            except AlertBlocked as error:
                reconciliation_status = str(error)
            try:
                # Admission pressure must still allow previously queued work to drain.
                if reconciliation_status in {'COMPLETE', 'PENDING', 'ALERT_OUTBOX_CAPACITY'}:
                    results[role] = self.outbox.send_once(ref, transports.get(destination.transport_ref))
                else:
                    results[role] = {'status': reconciliation_status, 'providerCalls': 0}
            except AlertBlocked as error:
                results[role] = {'status': str(error), 'providerCalls': 0}
            results[role]['reconciliationStatus'] = reconciliation_status
        return results


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--store', type=Path, required=True)
    args = parser.parse_args(argv)

    module, _, factory = os.environ.get('OUF_GATEWAY_R3_ALERT_RUNTIME', '').partition(':')
    try:
        primary, deputy, authorize, transports = getattr(import_module(module), factory)()
        if not callable(authorize) or not isinstance(transports, Mapping):
            raise ValueError('invalid runtime bindings')
    except Exception:
        print('R3_ALERT_RUNTIME_UNAVAILABLE', file=sys.stderr)
        return 1

    try:
        store = SQLiteOperationalIncidentStore(args.store)
        try:
            results = GatewayR3Alerts(store, primary=primary, deputy=deputy, authorize=authorize).run_once(transports)
        finally:
            store.close()
    except Exception:
        print('R3_ALERT_RUN_FAILED', file=sys.stderr)
        return 1

    print(json.dumps(results, sort_keys=True))
    healthy = {'ACCEPTED', 'NO_ELIGIBLE_DELIVERY', 'PENDING'}
    return int(any(result['status'] not in healthy or result.get('reconciliationStatus') not in {'COMPLETE', 'PENDING'}
                   for result in results.values()))


if __name__ == '__main__':
    raise SystemExit(main())
