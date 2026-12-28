"""Offline contract check. Update pins only from a reviewed owner delivery."""
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / 'contracts'
REGISTRY = json.loads((ROOT / 'config/shared-contracts.json').read_bytes())


def expected(path):
    key = path.relative_to(CONTRACTS)
    return REGISTRY[key.parts[0]]['sha256'][key.as_posix()]


def discrepancies(root=CONTRACTS, registry=REGISTRY):
    remaining = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
    for package, record in registry.items():
        owner = record['authority'].strip()
        if not owner or not record['sha256']:
            yield f'{package}: missing authority or pins'
        for name, pin in record['sha256'].items():
            if name.split('/')[0] != package or not re.fullmatch('[0-9a-f]{64}', pin):
                yield f'{owner} {name}: invalid entry'
            elif name not in remaining:
                yield f'{owner} {name}: missing'
            else:
                remaining.remove(name)
                raw = (root / name).read_bytes().replace(b'\r\n', b'\n')
                actual = hashlib.sha256(raw).hexdigest()
                if actual != pin:
                    yield f'{owner} {name}: expected {pin}, got {actual}'
    for name in sorted(remaining):
        yield f'{name}: unregistered'


if __name__ == '__main__':
    errors = list(discrepancies())
    if errors:
        raise SystemExit('\n'.join(errors))
    print(f'OK {len(REGISTRY)} contracts, {sum(len(r["sha256"]) for r in REGISTRY.values())} files')
