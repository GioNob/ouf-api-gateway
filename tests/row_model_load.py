"""Local Lua timing only. Run as python -B -m tests.row_model_load OUTPUT.csv."""
import argparse
import asyncio
import csv
from math import ceil
from pathlib import Path
import random
from tempfile import TemporaryDirectory
from time import perf_counter
from uuid import UUID

from tests.test_row_model_qualification import Engine, event, gw, human, transmit, v2


class Bundles:
    def __init__(self, base):
        self.base = Path(base)
        self.index = 0

    def mktemp(self, name):
        self.index += 1
        return self.base / (name + str(self.index))


def run(output, count, clients, seed):
    if not __debug__:
        raise RuntimeError('Assertions required')
    model = v2.vector('casi-riferimento/prima')['model']
    args = v2.vector('intento')['propose']
    read = dict(contract=model['contract'], unitProfileRef=model['source']['unitProfileRef'], view='ROW_MODEL',
                **{k: args[k] for k in ('analysisId', 'batchId', 'practiceRef')})
    rng = random.Random(seed)
    fields = ['field-%04d' % i for i in range(1000)]
    jobs = [(str(UUID(int=rng.getrandbits(128), version=4)), rng.randrange(125), rng.randint(40, 100))
            for _ in range(count)]
    withdrawal = event()
    with TemporaryDirectory() as folder, output.open('x', newline='', encoding='ascii') as stream:
        writer = csv.writer(stream)
        writer.writerow(['profile', 'class', 'correlation', 'client', 'page', 'delay_ms', 'lua_ms', 'error'])
        factory = Bundles(folder)
        for enabled in (False, True):
            profile = gw.release_routes(factory, enabled, False, batch=False, v2=enabled, exchange=enabled)
            label = 'on' if enabled else 'off'
            classes = ['status'] + (['page', 'proposal', 'withdrawal'] if enabled else [])
            samples = {k: [] for k in classes}
            errors = 0

            def dispatch(kind, correlation):
                if kind == 'status':
                    rpc = dict(jsonrpc='2.0', id=correlation, method='tools/call',
                               params=dict(name='ouf.system.status', arguments={}))
                    engine = Engine(human(), body=rpc)
                    gw.execute(engine, profile['public-mcp-endpoint'], ('serverless-post-function',))
                    assert engine.headers[b'x-ouf-delegation']
                elif kind == 'page':
                    gw.delegated((None, profile), 'read', dict(read, practiceRef=correlation), tenant=model['tenant'])
                elif kind == 'proposal':
                    gw.delegated((None, profile), 'propose', dict(args, commandKey=correlation), tenant=model['tenant'])
                else:
                    transmit(profile, 'udp', dict(withdrawal, eventId=correlation))

            async def client(number, first, last):
                nonlocal errors
                for index in range(first+number, last, clients):
                    correlation, page, delay = jobs[index]
                    for kind in classes:
                        await asyncio.sleep(delay / 1000)
                        start = perf_counter()
                        error = ''
                        try:
                            dispatch(kind, correlation)
                        except Exception as exc:
                            error = type(exc).__name__
                            errors += 1
                        ms = (perf_counter() - start) * 1000
                        if kind == 'page':
                            assert len(gw.wire(fields[page*8:page*8+8])) <= 8192
                        samples[kind].append(ms)
                        writer.writerow([label, kind, correlation, number, page, delay, round(ms, 6), error])

            async def group(first, last):
                await asyncio.gather(*(client(i, first, last) for i in range(clients)))

            start = perf_counter()
            split = count // 2
            asyncio.run(group(0, split))
            drained = perf_counter()
            # No listener restart here. Reload the same release after draining the first group.
            restored = gw.release_routes(factory, enabled, False, batch=False, v2=enabled, exchange=enabled)
            assert profile == restored
            profile = restored
            ready = perf_counter()
            asyncio.run(group(split, count))
            print(label, 'drain1_s', round(drained-start, 3), 'reload_s', round(ready-drained, 3),
                  'drain2_s', round(perf_counter()-ready, 3), 'errors', errors, flush=True)
            for name, values in samples.items():
                print(name, len(values), 'p99_ms', round(sorted(values)[ceil(.99*len(values))-1], 3), flush=True)
            if errors:
                raise RuntimeError('Failed mediation samples')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--count', type=int, default=3000)
    parser.add_argument('--clients', type=int, default=100)
    parser.add_argument('--seed', type=int, default=36)
    args = parser.parse_args()
    run(args.output, args.count, args.clients, args.seed)
