"""Common bearer policy for standalone materializers and release families."""
import os
from pathlib import Path


def oidc_options():
    ttl = int(os.environ.get('OUF_OIDC_JWK_TTL_SECONDS', '900'))
    if ttl <= 0:
        raise ValueError('OUF_OIDC_JWK_TTL_SECONDS must be positive')
    folder = Path(__file__).with_name("lua")
    hook = (folder / "oidc_availability.lua").read_text("utf8")
    hook = hook.replace('__OWNER_EXIT__', (folder / 'owner_exit.lua').read_text('utf8').rstrip())
    return {
        'jwk_expires_in': ttl,
        '_meta': {'pre_function': hook.replace('__RETRY_AFTER__', (folder / 'retry_after.lua').read_text('utf8').rstrip())},
    }
