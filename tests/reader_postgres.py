"""Seed the two read projections used by Gateway in the disposable CI database."""
import json
import os
from pathlib import Path

from tests.test_codelist_exchange import digest, wire


def reader_rows():
    root = Path(__file__).resolve().parents[1] / 'contracts/ouf.csv-reader-proofs.v1'
    vector = json.loads((root / '01.json').read_bytes())
    proof = vector['transport']
    assert digest(proof) == vector['proofHash']
    pin = {key: proof[key] for key in ('fileHash', 'profileHash', 'unitProfileRef')}
    pin['typedColumns'] = dict(contract=proof['contract'], proofHash=vector['proofHash'])
    practice = json.loads((root / 'vectors/02-binding.json').read_bytes())['positive']['practiceRef']
    return practice, wire(pin).decode(), digest(pin), wire(proof).decode(), vector['proofHash']


if __name__ == '__main__':
    import psycopg

    practice, document, pin_hash, transport, proof_hash = reader_rows()
    with psycopg.connect(os.environ['OUF_TEST_READER_DSN'], connect_timeout=5) as db:
        db.execute('create schema ouf_onboarding')
        db.execute('''create table ouf_onboarding.csv_pin (
            practice_id uuid, version integer, document text, reader_pin_hash text,
            primary key (practice_id, version))''')
        db.execute('''create table ouf_onboarding.csv_reader_proofs (
            practice_id uuid primary key, transport text, proof_hash text)''')
        db.execute('insert into ouf_onboarding.csv_pin values (%s, 1, %s, %s)', (practice, document, pin_hash))
        db.execute('insert into ouf_onboarding.csv_reader_proofs values (%s, %s, %s)', (practice, transport, proof_hash))
    with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8') as env:
        print(f'OUF_TEST_READER_PRACTICE={practice}', file=env)
