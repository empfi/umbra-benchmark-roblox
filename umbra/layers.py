"""Unpack keyless packed loaders statically, so the VM inside can be graded and counted like plain text.

A packed loader keeps its VM as base85 text (a 4-character header, `z` for `!!!!!`, five digits to a
little-endian 32-bit word), compressed with raw LZMA or Zstd. Nothing here runs a sample: the blobs are
decoded as data and only output that is Lua source is kept. Writes layers/<group>/<stem>.layer.lua.
Some builds change the base85 per build: the character offset and a table of characters that stand for
five-character groups are read from the loader, and the order of the five digit weights, which a flattened
state machine hides, is found by trying all 120 orders until the output decompresses to Lua source.
Zstd layers need the `zstandard` package (installed with Umbra).
"""
import itertools
import lzma
import re
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAYERS = ROOT / "layers"
BLOB = re.compile(rb"\[(=*)\[(.*?)\]\1\]", re.S)
ZSTD = b"\x28\xb5\x2f\xfd"
WEIGHTS = (85 ** 4, 85 ** 3, 85 ** 2, 85, 1)
OFFSET = re.compile(rb"\(\w+-(\d+)\)\*52200625")
GROUPS = re.compile(rb'\{((?:(?:\["(?:\\.|.)"\]|\w)="[^"\\]{5}",?){3,})\}')
ENTRY = re.compile(rb'(?:\["(\\.|.)"\]|(\w))="([^"\\]{5})"')


def base85(text, offset=33, groups=None, weights=WEIGHTS):
    groups = groups or {b"z": b"!!!!!"}
    text = re.sub(b"[" + re.escape(b"".join(groups)) + b"]", lambda m: groups[m[0]], text[4:])  # one pass, as gsub
    words = (text[k:k + 5] for k in range(0, len(text) // 5 * 5, 5))
    return b"".join(struct.pack("<I", sum((c - offset) * w for c, w in zip(word, weights)) & 0xFFFFFFFF)
                    for word in words)


def alphabet(data):
    """The base85 offset and five-character groups that this build's loader declares, if it changes them."""
    code = BLOB.sub(b"", data)
    found, table = OFFSET.search(code), GROUPS.search(code)
    groups = {(a or b).replace(b"\\", b""): v for a, b, v in ENTRY.findall(table[1])} if table else None
    return int(found[1]) if found else 33, groups


def decompress(raw):
    if raw.startswith(ZSTD):
        import zstandard  # only Zstd layers need it
        return zstandard.ZstdDecompressor().decompressobj().decompress(raw)
    unpack = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 0,
                                                               "dict_size": 1 << 26}])
    return unpack.decompress(raw)


def is_source(data):
    head = data[:4096]
    return bool(head) and sum(32 <= b < 127 or b in (9, 10, 13) for b in head) / len(head) > 0.95


def attempt(text, *args):
    try:
        out = decompress(base85(text, *args))
    except (lzma.LZMAError, ValueError, ImportError):
        return None
    return out if is_source(out) else None


def unpack(data):
    """The Lua source decoded from the sample's packed blobs, or None when it holds none."""
    offset, groups = alphabet(data)
    found = []
    for m in BLOB.finditer(data):
        if len(m[2]) < 1024:
            continue
        out = attempt(m[2], offset, groups)
        if out is None and (offset, groups) != (33, None):
            weights = next((w for w in itertools.permutations(WEIGHTS) if attempt(m[2][:8004], offset, groups, w)), None)
            out = weights and attempt(m[2], offset, groups, weights)
        if out:
            found.append(out)
    return b"\n".join(found) or None


def main(groups):
    from . import agent_grades
    for group in groups:
        for path in agent_grades.files_for(group):
            layer = unpack(path.read_bytes())
            if layer:
                out = LAYERS / group / f"{path.stem}.layer.lua"
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(layer)
                print(f"{group}/{path.name}: {len(layer):,} bytes of Lua source -> {out.relative_to(ROOT)}")
