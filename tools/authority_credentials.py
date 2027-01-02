"""Read a configured installation credential without logging its source or value."""
import os
import re
import stat


CREDENTIAL_MAX_BYTES = 4096


def credential(config, file_key, env_key):
    if (file_key in config) == (env_key in config):
        raise ValueError(f'exactly one of {file_key} and {env_key} required')
    if env_key in config:
        name = config[env_key]
        if isinstance(name, str) and re.fullmatch(r'[A-Z][A-Z0-9_]{0,127}', name):
            value = os.environ.get(name)
            if value is not None:
                return value
        raise ValueError(f'invalid {env_key}')
    return file_credential(config[file_key], file_key)


def file_credential(path, field):
    if not isinstance(path, str) or not path:
        raise ValueError(f'invalid {field}')

    def nonblocking(name, flags):
        return os.open(name, flags | getattr(os, 'O_NONBLOCK', 0))

    try:
        with open(path, 'rb', opener=nonblocking) as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > CREDENTIAL_MAX_BYTES:
                raise ValueError()
            raw = stream.read(CREDENTIAL_MAX_BYTES + 1)
        if len(raw) > CREDENTIAL_MAX_BYTES:
            raise ValueError()
        value = raw.decode('utf-8')
    except (OSError, ValueError):
        raise ValueError(f'invalid {field}') from None
    if value.endswith('\n'):
        value = value[:-1].removesuffix('\r')
    if not value or any(char in value for char in '\r\n\x00'):
        raise ValueError(f'invalid {field}')
    return value
