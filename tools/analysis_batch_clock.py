"""Read-only Linux LP64 kernel time discipline for the optional M8 profile."""
import ctypes
import sys


class _Timex(ctypes.Structure):
    # Linux struct timex on LP64. Allocate the full output, including reserved
    # words. Only the prefix through status is used. modes=0 is a query.
    _fields_ = [
        ('modes', ctypes.c_uint32), ('_pad', ctypes.c_uint32),
        ('offset', ctypes.c_int64), ('freq', ctypes.c_int64),
        ('maxerror', ctypes.c_int64), ('esterror', ctypes.c_int64),
        ('status', ctypes.c_int32), ('_rest', ctypes.c_int32 * 41),
    ]


UNSYNC = object()


def synchronized(max_error_ms):
    return discipline(max_error_ms) is True


def discipline(max_error_ms):
    """Return True for proof, UNSYNC for bounded loss, False for a hard failure."""
    if sys.platform != 'linux' or ctypes.sizeof(ctypes.c_void_p) != 8:
        return False
    try:
        query = ctypes.CDLL(None).adjtimex
        query.argtypes = [ctypes.POINTER(_Timex)]
        query.restype = ctypes.c_int
        sample = _Timex()
        state = query(ctypes.byref(sample))
    except (AttributeError, OSError):
        return False
    # TIME_ERROR=5, STA_UNSYNC=0x40. maxerror is always in microseconds.
    if not 0 <= state <= 5:
        return False
    if sample.status & 0x40:
        # The kernel sets maxerror to NTP_PHASE_LIMIT (16 s) with STA_UNSYNC:
        # it carries no measurement. The caller bounds the loss by time and skew.
        return False if sample.status & 0x80 else UNSYNC  # STA_CLOCKERR
    return state < 5 and 0 <= sample.maxerror <= max_error_ms * 1000
