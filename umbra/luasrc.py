"""Static analysis of Lua source: a lenient lexer.

Everything here works on text decoded as latin-1, so each byte maps to one char and
binary chunks or odd encodings never raise.
"""
import re

KEYWORDS = frozenset(
    "and break do else elseif end false for function goto if in local nil not or repeat return then true until while".split()
)
_NAME = re.compile(r"[A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*")
_NUMBER = re.compile(
    r"0[xX](?:[0-9a-fA-F]*\.?[0-9a-fA-F]*)(?:[pP][+-]?\d+)?|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?"
)
_LONG_OPEN = re.compile(r"\[(=*)\[")
# Matched in place: slicing the rest of a megabyte file per escape is quadratic.
_DEC, _HEX, _UNI = re.compile(r"\d{1,3}"), re.compile(r"[0-9a-fA-F]{0,2}"), re.compile(r"\{([0-9a-fA-F]+)\}")
_OPS = ("...", "..", "==", "~=", "<=", ">=", "::", "//", "<<", ">>")
_ESCAPES = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
            "\\": "\\", '"': '"', "'": "'", "\n": "\n", "\r": "\n"}


def parse_number(text):
    t = text.lower().rstrip("uli")  # LuaJIT suffixes: 1LL, 1ULL, 1i
    try:
        if t.startswith("0x"):
            return float.fromhex(t) if ("." in t or "p" in t) else int(t, 16)
        return float(t) if ("." in t or "e" in t) else int(t)
    except ValueError:
        return None


def _quoted(src, i, quote):
    """Decodes a quoted string starting after its opening quote. Returns (value, end)."""
    out, n = [], len(src)
    while i < n:
        c = src[i]
        if c == quote:
            return "".join(out), i + 1
        if c == "\n":
            break  # unterminated
        if c != "\\":
            out.append(c)
            i += 1
            continue
        i += 1
        c = src[i] if i < n else ""
        if c in _ESCAPES:
            out.append(_ESCAPES[c])
            i += 2 if src[i:i + 2] in ("\r\n", "\n\r") else 1
        elif c in "0123456789":
            d = _DEC.match(src, i).group()
            out.append(chr(int(d) % 256))
            i += len(d)
        elif c == "x":
            h = _HEX.match(src, i + 1).group()
            out.append(chr(int(h, 16)) if h else "x")
            i += 1 + len(h)
        elif c == "z":
            i += 1
            while i < n and src[i] in " \t\r\n\v\f":
                i += 1
        elif c == "u" and src[i + 1:i + 2] == "{":
            m = _UNI.match(src, i + 1)
            if m:
                out.append(chr(min(int(m.group(1), 16), 0x10FFFF)).encode("utf-8", "surrogatepass").decode("latin-1"))
                i = m.end()
            else:
                out.append("u")
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out), i


def tokenize(src):
    """Returns a list of (kind, value, start, end): kind is name, keyword, number, string or op.

    Lenient by design: obfuscated output can be strange, and unknown characters
    simply become single-character op tokens.
    """
    toks, i, n = [], 0, len(src)
    if src.startswith("#"):  # shebang line
        i = src.find("\n") if "\n" in src else n
    while i < n:
        c = src[i]
        if c in " \t\r\n\v\f":
            i += 1
        elif src.startswith("--", i):
            m = _LONG_OPEN.match(src, i + 2)
            if m:
                end = src.find("]" + m.group(1) + "]", m.end())
                i = n if end < 0 else end + len(m.group(1)) + 2
            else:
                end = src.find("\n", i)
                i = n if end < 0 else end
        elif c == "[" and _LONG_OPEN.match(src, i):
            m = _LONG_OPEN.match(src, i)
            close = "]" + m.group(1) + "]"
            end = src.find(close, m.end())
            end = n if end < 0 else end
            body = src[m.end():end]
            if body.startswith("\r\n") or body.startswith("\n\r"):
                body = body[2:]
            elif body[:1] in ("\n", "\r"):
                body = body[1:]
            toks.append(("string", body, i, end + len(close)))
            i = end + len(close)
        elif c in "\"'":
            value, j = _quoted(src, i + 1, c)
            toks.append(("string", value, i, j))
            i = j
        elif c in "0123456789" or (c == "." and src[i + 1:i + 2] in tuple("0123456789")):
            j = _NUMBER.match(src, i).end()
            while j < n and src[j] in "uUlLi":
                j += 1
            toks.append(("number", parse_number(src[i:j]), i, j))
            i = j
        else:
            m = _NAME.match(src, i)
            if m:
                word = m.group()
                toks.append(("keyword" if word in KEYWORDS else "name", word, i, m.end()))
                i = m.end()
                continue
            op = next((o for o in _OPS if src.startswith(o, i)), c)
            toks.append(("op", op, i, i + len(op)))
            i += len(op)
    return toks

