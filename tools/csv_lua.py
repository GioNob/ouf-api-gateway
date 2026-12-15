"""Select CSV code at bundle generation while keeping legacy Lua bytes stable."""
from pathlib import Path


def lua_source(name, *, csv=False):
    source = (Path(__file__).with_name('lua') / name).read_text(encoding='utf-8')
    prefix, *blocks = source.split('-- BEGIN CSV\n')
    for block in blocks:
        branches, rest = block.split('-- END CSV\n', 1)
        current, separator, previous = branches.partition('--[[ LEGACY\n')
        if separator:
            if not previous.endswith('--]]\n'):
                raise ValueError(f'{name}: malformed legacy Lua block')
            previous = previous[:-5]
        prefix += (current if csv else previous) + rest
    return prefix
