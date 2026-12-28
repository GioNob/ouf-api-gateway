"""Single-flight for validated reads. No persistent keys, payloads or locks."""
from collections import OrderedDict
from concurrent.futures import Future
from itertools import count
from multiprocessing.managers import BaseManager
from threading import Lock, Thread
import time


class Reads:
    TTL = 15
    MAX_ENTRIES = 128
    MAX_BYTES = 16 * 1024 * 1024
    MAX_FLIGHTS = 128

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.lock = Lock()
        self.sequence = count(1)
        self.pending = {}
        self.cache = OrderedDict()
        self.size = 0

    def _evict(self):
        _, (_, result) = self.cache.popitem(last=False)
        self.size -= len(result.body)

    def _expire(self, now):
        while self.cache and next(iter(self.cache.values()))[0] <= now:
            self._evict()
        for key, (_, deadline, future) in list(self.pending.items()):
            if deadline <= now:
                del self.pending[key]
                future.set_result(None)

    def sweep(self):
        with self.lock:
            self._expire(self.clock())

    def acquire(self, key, timeout):
        with self.lock:
            now = self.clock()
            self._expire(now)
            if key in self.cache:
                return None, self.cache[key][1]
            if key not in self.pending:
                if len(self.pending) >= self.MAX_FLIGHTS:
                    return None, None
                owner = next(self.sequence)
                self.pending[key] = owner, now + timeout, Future()
                return owner, None
            _, deadline, future = self.pending[key]
        # A waiter never takes a second provider slot, even on timeout.
        try:
            return None, future.result(timeout=max(0, deadline - self.clock()))
        except TimeoutError:
            return None, None

    def finish(self, key, owner, result):
        with self.lock:
            now = self.clock()
            self._expire(now)
            flight = self.pending.get(key)
            if not flight or flight[0] != owner:
                return False
            del self.pending[key]
            flight[2].set_result(result)
            if result is not None and result.status == 200 and len(result.body) <= self.MAX_BYTES:
                while len(self.cache) >= self.MAX_ENTRIES or self.size + len(result.body) > self.MAX_BYTES:
                    self._evict()
                self.cache[key] = now + self.TTL, result
                self.size += len(result.body)
            return True


# The HTTP server forks per connection to keep the POSIX hard deadline.
# One local coordinator per configuration generation, shared by all children.
class ReadManager(BaseManager):
    pass


def shared_reads():
    reads = Reads()

    def purge():
        while True:
            time.sleep(1)
            reads.sweep()

    Thread(target=purge, daemon=True).start()
    return reads


ReadManager.register('reads', shared_reads, exposed=('acquire', 'finish', 'sweep'))
