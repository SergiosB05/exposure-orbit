"""Comparable, hashable version keys. Records retain their separate input spellings."""
import re
from functools import lru_cache

ECOSYSTEMS = ('plain', 'wren', 'heron', 'crane')
NUM = r'(?:0|[1-9][0-9]{0,8})'
TRIPLE = rf'{NUM}\.{NUM}\.{NUM}'
IDS = r'[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*'
WREN = re.compile(rf'({TRIPLE})(?:-({IDS}))?(?:\+{IDS})?')
HERON = re.compile(rf'(?:({NUM})!)?({NUM}(?:\.{NUM}){{0,4}})(?:(a|b|rc|\.post|\.dev)({NUM}))?')
CRANE = re.compile(rf'(?:({NUM}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?')


def crane_part(s):
    # Explicit end markers order tilde below a missing run, and letters above it.
    key = []
    for letters, digits in re.findall(r'([^0-9]*)([0-9]*)', s):
        if len(digits) > 9:
            raise ValueError
        text = tuple({'~': -1, '.': 128, '+': 129}.get(c, ord(c)) for c in letters)
        key.append((text + (0,), int(digits or 0)))
    return tuple(key)


@lru_cache(32768)
def version(eco, v):
    if not 1 <= len(v) <= 64:
        raise ValueError
    if eco == 'plain' and re.fullmatch(TRIPLE, v):
        return tuple(map(int, v.split('.')))
    if eco == 'wren' and (match := WREN.fullmatch(v)):
        core, pre = match.groups()
        ids = []
        for x in pre.split('.') if pre else ():
            if x.isdigit():
                if not re.fullmatch(NUM, x):
                    raise ValueError
                ids.append((1, int(x)))
            else:
                ids.append((0, x))
        return tuple(map(int, core.split('.'))), pre is None, tuple(ids)
    if eco == 'heron' and (match := HERON.fullmatch(v)):
        epoch, release, kind, n = match.groups()
        parts = tuple(map(int, release.split('.')))
        rank = ('.dev', 'a', 'b', 'rc', None, '.post').index(kind)
        return int(epoch or 0), parts + (0,) * (5-len(parts)), rank, int(n or 0)
    if eco == 'crane' and (match := CRANE.fullmatch(v)):
        epoch, upstream, revision = match.groups()
        return int(epoch or 0), crane_part(upstream), crane_part(revision or '0')
    raise ValueError
