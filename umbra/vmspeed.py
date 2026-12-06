"""Static speed: Luau instructions an obfuscated program spends per instruction of its own work.

Each sample is compiled with ``luau-compile --text`` (parse and compile only: samples are never run).
In the bytecode listing the interpreter is the loop that compares one register with the most numeric
constants. For each handler the cost is the instructions from the loop head through the compare tree
(dispatch) plus the fewest instructions from the handler back to the loop head (body).

* A VM fetches its next opcode from a table, and each VM instruction stands for about one Luau
  instruction of the original, so its slowdown is dispatch + body.
* A state machine (flattened control flow) jumps between blocks of the original code, so its slowdown
  is (dispatch + body) / (body - transition), where the transition sets the next state and jumps.
"""
import math
import re
import statistics
import subprocess

LINE = re.compile(r"^(?:(L\d+): )?([A-Z_]+)\b ?(.*)$")
CMP_RR = {"JUMPIFLE", "JUMPIFLT", "JUMPIFNOTLE", "JUMPIFNOTLT", "JUMPIFEQ", "JUMPIFNOTEQ"}
ARITH = ("ADD", "SUB", "MUL", "DIV", "IDIV", "MOD", "POW", "BAND", "BOR", "BXOR")
CONST = ("LOADN", "LOADK")
NOT_WRITES = ("JUMP", "SET", "CAPTURE", "RETURN", "FOR", "CALL", "NAMECALL", "CLOSEUPVALS")


def listing(path):
    out = subprocess.run(["luau-compile", "--text", "-O2", "-g0", str(path)], capture_output=True, timeout=600)
    return out.stdout.decode("latin-1")


def functions(text):
    fns, cur = [], None
    for raw in text.splitlines():
        if raw.startswith("Function "):
            cur = []
            fns.append(cur)
        elif cur is not None and raw and raw[0] != " ":
            m = LINE.match(raw)
            if m and m.group(2) != "REMARK":
                label, op, args = m.groups()
                target = re.search(r"\bL\d+\b", args)
                cur.append({"label": label, "op": op, "args": args.split(), "target": target and target.group(0)})
    return fns


def successors(fn, labels, i):
    ins = fn[i]
    op, t = ins["op"], labels.get(ins["target"])
    if op == "RETURN":
        return []
    if op in ("JUMP", "JUMPBACK", "JUMPX"):
        return [t]
    nxt = [i + 1] if i + 1 < len(fn) else []
    return nxt + [t] if t is not None and op.startswith(("JUMP", "FOR")) else nxt


def compares(fn):
    """Compares of a register (or a value computed from it) with a number: (index, register, feed indices)."""
    found, consts, derived = [], {}, {}
    for i, ins in enumerate(fn):
        op, a = ins["op"], ins["args"]
        if ins["label"]:
            consts, derived = {}, {}  # shortcut: a feed never crosses a label; compilers emit them adjacent
        if op == "JUMPXEQKN":
            root, chain = derived.get(a[0], (a[0], []))
            found.append((i, root, chain))
        elif op in CMP_RR:
            regs = [r for r in a[:2] if r not in consts]
            if len(regs) == 1:
                root, chain = derived.get(regs[0], (regs[0], []))
                found.append((i, root, chain + [consts[r] for r in a[:2] if r in consts]))
        if a and not op.startswith(NOT_WRITES):
            consts.pop(a[0], None)
            derived.pop(a[0], None)
            if op in CONST:
                consts[a[0]] = i
            elif op.startswith(ARITH) and len(a) > 1:
                src = next((r for r in a[1:3] if r.startswith("R")), None)
                if src:
                    root, chain = derived.get(src, (src, []))
                    derived[a[0]] = (root, chain + [i])
    return found


def bfs(fn, labels, start, stop):
    """Fewest instructions from start until stop(index) holds, and the path; None if unreachable."""
    parent, frontier = {start: None}, [start]
    while frontier:
        nxt = []
        for i in frontier:
            if stop(i):
                path = []
                while i is not None:
                    path.append(i)
                    i = parent[i]
                return path[::-1]
            for s in successors(fn, labels, i):
                if s is not None and s < len(fn) and s not in parent:
                    parent[s] = i
                    nxt.append(s)
        frontier = nxt
    return None


def analyse(fn):
    cmp = compares(fn)
    if len(cmp) < 8:
        return None
    labels = {ins["label"]: i for i, ins in enumerate(fn) if ins["label"]}
    loops = [(labels[ins["target"]], i) for i, ins in enumerate(fn) if labels.get(ins["target"], len(fn)) < i]
    best = None  # the dispatch loop: the loop enclosing the most compares on one register, innermost on ties
    for reg in {r for _, r, _ in cmp}:
        idx = [i for i, r, _ in cmp if r == reg]
        for head, back in loops:
            n = sum(1 for i in idx if head <= i <= back)
            if n >= 8 and (best is None or (n, head - back) > best[0]):
                best = ((n, head - back), reg, head, back)
    if not best:
        return None
    _, reg, head, back = best
    nodes = {i for i, r, _ in cmp if r == reg and head <= i <= back}
    feeds = {f for i, r, chain in cmp if i in nodes for f in chain}

    def tree(root):
        entries, stack, seen = {}, [(root, 0)], set()
        while stack:
            i, k = stack.pop()
            if i is None or i >= len(fn) or i in seen:
                continue
            seen.add(i)
            if i in nodes or i in feeds or fn[i]["op"] in ("JUMP", "JUMPX"):
                stack += [(t, k + 1) for t in successors(fn, labels, i)]
            else:
                entries.setdefault(i, k)
        return entries, len(seen & nodes)

    # the root reaches the most compares (a guard such as op % 64 == 0 may come before it)
    root, entries, reach = None, {}, -1
    for i in sorted(nodes):
        e, n = tree(min([f for f in feeds if i - 4 <= f < i] + [i]))
        if n > reach:
            root, entries, reach = i, e, n
        if n * 2 > len(nodes):
            break
    prelude = bfs(fn, labels, head, lambda i: i == root)
    if prelude is None:
        return None
    fetched = any(fn[i]["args"][:1] == [reg] and not fn[i]["op"].startswith(NOT_WRITES + CONST) for i in prelude)
    handlers = []
    for e, d in entries.items():
        path = bfs(fn, labels, e, lambda i: fn[i]["op"] == "RETURN" or head in successors(fn, labels, i))
        if path:
            handlers.append((len(prelude) - 1 + d, len(path), transition(fn, path, reg)))
    if len(handlers) < 4:
        return None
    # a state machine's handlers set the next state from a constant; a VM's fetch it
    state = not fetched and sum(1 for *_, t in handlers if t) * 2 > len(handlers)
    return {"kind": "state_machine" if state else "vm", "compares": len(nodes), "handlers": handlers}


def transition(fn, path, reg):
    """Instructions on a handler's path that only move to the next state: constant loads into the state
    register (directly or through a temporary) and jumps. 0 when the state is not set from a constant."""
    loaded, count, sets = {}, 0, False
    for i in path:
        op, a = fn[i]["op"], fn[i]["args"]
        if op in CONST:
            loaded[a[0]] = True
            if a[0] == reg:
                count, sets = count + 1, True
        elif op == "MOVE" and a[0] == reg and loaded.get(a[1]):
            count, sets = count + 2, True
        if op.startswith("JUMP") and fn[i]["target"]:
            count += op in ("JUMP", "JUMPBACK", "JUMPX")
    return count if sets else 0


def measure(text):
    """{'kind', 'slowdown', ...} for the interpreter loop in a listing() text, or None when none is found."""
    found, total = [], 0
    for fn in functions(text):
        total += len(fn)
        r = analyse(fn)
        if r:
            found.append((r, len(fn)))
    # A VM runs the program, and a state machine beside it is its loader. Without a VM, a state machine is
    # the program only if its function holds most of the code (Prometheus 90%+, a packed loader under 30%).
    vms = [r for r, _ in found if r["kind"] == "vm"]
    best = max(vms or [r for r, size in found if size * 2 >= total], key=lambda r: r["compares"], default=None)
    if not best:
        return None
    hs = best["handlers"]
    if best["kind"] == "vm":
        per = [d + b for d, b, _ in hs]
    else:
        per = [(d + b) / max(1, b - t) for d, b, t in hs]
    return {"kind": best["kind"], "compares": best["compares"], "handlers": len(hs),
            "dispatch": statistics.median(d for d, _, _ in hs), "body": statistics.median(b for _, b, _ in hs),
            "slowdown": round(statistics.median(per), 1)}


def score(slowdown):
    """10 at no slowdown, 5 at 10x, 0 at 100x or worse."""
    return round(max(0.0, min(10.0, 10 - 5 * math.log10(max(1.0, slowdown)))), 1)
