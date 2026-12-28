"""Common bearer policy for standalone materializers and release families."""
import os
from pathlib import Path


def oidc_options():
    ttl = int(os.environ.get('OUF_OIDC_JWK_TTL_SECONDS', '900'))
    if ttl <= 0:
        raise ValueError('OUF_OIDC_JWK_TTL_SECONDS must be positive')
    return {
        'jwk_expires_in': ttl,
        '_meta': {'pre_function': (Path(__file__).parent / 'lua/oidc_availability.lua').read_text(encoding='utf-8')},
    }
