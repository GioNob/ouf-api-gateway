"""Compile ordered THS GET alternatives into APISIX rewrite checks."""
import json
import re
from pathlib import Path


SURFACES = json.loads((Path(__file__).resolve().parents[1] /
                       'config/ths-page-route-contract-v1.json').read_bytes())['surfaces']
UUID = '%-'.join('[0-9a-f]' * n for n in (8, 4, 4, 4, 12))

# Each capture consumes one raw component. Decode only after matching the
# complete query, so encoded delimiters never turn into new parameters.
FIELDS = {
    'value': ('[%w._~-]+', 'true'),
    'uuid': (UUID, 'true'),
    'fileId': (UUID.replace('a-f', 'a-fA-F'), 'true'),
    'start': ('%d+', "#v<=4 and (v=='0' or v:sub(1,1)~='0')"),
    'discoveryVersion': ('%d+', "#v<=16 and (v=='0' or v:sub(1,1)~='0')"),
    'line': ('[1-9]%d*', '#v<=9'),
    'page': ('[1-9]%d*', '#v<=7 and tonumber(v)<=1000000'),
    'destinationOffset': ('%d+', "#v<=7 and (v=='0' or v:sub(1,1)~='0') and tonumber(v)<=1000000"),
    'destinationLimit': ('[1-9]%d*', '#v<=2 and tonumber(v)<=50'),
    'offset': ('%d+', "#v<=10 and (v=='0' or v:sub(1,1)~='0') and tonumber(v)<=2147483647 and tonumber(v)%50==0"),
    'table': ('[%w._~*+%%-]+', 'cursor(v,8192)'),
    'linked': ('[%w._~*+%%-]+', 'cursor(v,256)'),
    'reference': ("[%w._~!'()*%%%-]+", 'cursor(v,512)'),
    'opaque': ("[%w._~!'()*%%%-]+", 'cursor(v)'),
    'form': ('[%w._*+%%-]+', 'cursor(v)'),
    'policy': ('[%w._%%-]+', "policy(v)"),
    'grant': ('[%w._%%-]+', 'identifier(v,128)'),
}

IDENTIFIER = """
    local function identifier(s, limit)
        local id = s:gsub('%%3A', ':')
        return #id<=limit and not id:find('%%')
    end
    local function policy(s)
        local id, version = s:match('^(.+)%%3A([0-9]+)$')
        return id and identifier(id,128) and #version<=19
    end
"""

# LuaJIT has no utf8 library. Count Java UTF-16 units, rejecting malformed
# UTF-8, ISO controls and blank cursors before forwarding the original URI.
CURSOR = """
    local function cursor(s, limit)
        limit = limit or 4096
        if #s>limit*9 or s:gsub('%%%x%x',''):find('%%') then return false end
        s = s:gsub('%+', ' '):gsub('%%(%x%x)', function(h) return string.char(tonumber(h,16)) end)
        local i, units, text = 1, 0, false
        while i<=#s do
            local cp, n, min = s:byte(i), 0, 0
            if cp>=240 then n,min,cp=3,65536,cp-240
            elseif cp>=224 then n,min,cp=2,2048,cp-224
            elseif cp>=192 then n,min,cp=1,128,cp-192
            elseif cp>=128 then return false end
            for j=1,n do
                local b=s:byte(i+j)
                if not b or b<128 or b>=192 then return false end
                cp=cp*64+b-128
            end
            if cp<min or cp>1114111 or (cp>=55296 and cp<=57343)
                or cp<32 or (cp>=127 and cp<=159) then return false end
            if cp~=32 and cp~=5760 and (cp<8192 or cp>8202 or cp==8199)
                and cp~=8232 and cp~=8233 and cp~=8287 and cp~=12288 then text=true end
            units=units+(cp>65535 and 2 or 1)
            if units>limit then return false end
            i=i+n+1
        end
        return text
    end
"""


def get_query_guard(surface, endpoint):
    """Return from the current Lua function on either success or rejection."""
    return query_guard(SURFACES[surface]['getQueries'][endpoint])


def query_guard(variants):
    lines = []
    if '' in variants:
        lines.append('    if not query then return end')
    lines.append('    if not query then return ngx.exit(400) end')
    for template in filter(None, variants):
        parts, checks, names, keys = [], [], [], set()
        for pair in template.split('&'):
            key, value = pair.split('=')
            if key in keys or not re.fullmatch('[A-Za-z]+', key):
                raise ValueError(pair)
            keys.add(key)
            if re.fullmatch(r'\{[A-Za-z]+\}', value):
                pattern, check = FIELDS[value[1:-1]]
                name = f'p{len(names)}'
                names.append(name)
                parts.append(f'{key}=({pattern})')
                if check != 'true':
                    checks.append(re.sub(r'\bv\b', name, check))
            elif value.isalnum():
                parts.append(pair)
            else:
                raise ValueError(pair)
        if not names:
            lines.append(f'    if query == "{template}" then return end')
            continue
        condition = ' and '.join(['p0', *checks])
        lines.append(f'    do local {",".join(names)} = query:match("^{"&".join(parts)}$")')
        lines.append(f'        if {condition} then return end end')
    body = '\n'.join(lines) + '\n    return ngx.exit(400)\n'
    if 'cursor(' in body:
        body = CURSOR + body
    if 'identifier(' in body:
        body = IDENTIFIER + body
    return body
