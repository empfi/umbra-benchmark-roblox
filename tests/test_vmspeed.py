import shutil
import tempfile
import unittest
from pathlib import Path

from umbra import vmspeed

# A ten-opcode VM with a binary dispatch tree, and the same kind of loop driven by constant states.
VM = """
local code, regs, pc = {}, {}, 1
while true do
  local ins = code[pc]
  local op = ins[1]
  if op < 5 then
    if op < 2 then
      if op < 1 then regs[ins[2]] = regs[ins[3]] else regs[ins[2]] = regs[ins[3]] + regs[ins[4]] end
    elseif op < 3 then regs[ins[2]] = regs[ins[3]] - regs[ins[4]]
    elseif op < 4 then regs[ins[2]] = regs[ins[3]] * regs[ins[4]]
    else regs[ins[2]] = ins[3] end
  else
    if op < 7 then
      if op < 6 then regs[ins[2]] = #regs[ins[3]] else regs[ins[2]] = {} end
    elseif op < 8 then regs[ins[2]][regs[ins[3]]] = regs[ins[4]]
    elseif op < 9 then regs[ins[2]] = regs[ins[3]][regs[ins[4]]]
    else return regs[ins[2]] end
  end
  pc = pc + 1
end
"""
STATES = """
local s, a, b, c = 1, 0, 0, 0
while s do
  if s < 5 then
    if s < 2 then
      if s < 1 then a = b + c; s = 7 else b = a * 2; c = b - a; s = 3 end
    elseif s < 3 then c = c + 1; a = a - c; s = 9
    elseif s < 4 then b = b * c; a = b % 7; s = 2
    else a = c; b = a + 1; s = 6 end
  else
    if s < 7 then
      if s < 6 then c = a // 2; b = c + a; s = 0 else a = a + b; c = a - 1; s = 8 end
    elseif s < 8 then b = c * 3; c = b + a; s = 4
    elseif s < 9 then a = c - b; b = a % 5; s = 5
    else s = nil end
  end
end
print(a, b, c)
"""


@unittest.skipUnless(shutil.which("luau-compile"), "needs luau-compile on PATH")
class VmSpeedTests(unittest.TestCase):
    def measure(self, source):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "x.lua")
            path.write_text(source, encoding="utf-8")
            return vmspeed.measure(vmspeed.listing(path))

    def test_vm_counts_dispatch_and_handler(self):
        r = self.measure(VM)
        self.assertEqual(r["kind"], "vm")
        self.assertEqual(r["compares"], 9)
        # fetch (2) + about log2(10) compares of 2 instructions each, then a handler of a few table accesses
        self.assertTrue(6 <= r["dispatch"] <= 12, r)
        self.assertTrue(4 <= r["body"] <= 12, r)
        self.assertEqual(r["slowdown"], r["dispatch"] + r["body"])

    def test_state_machine_divides_by_useful_work(self):
        r = self.measure(STATES)
        self.assertEqual(r["kind"], "state_machine")
        self.assertLess(r["slowdown"], r["dispatch"] + r["body"])
        self.assertGreater(r["slowdown"], 1)

    def test_vm_wins_over_its_loader(self):
        r = self.measure(f"local function load()\n{STATES}\nend\nlocal function run()\n{VM}\nend\nload() run()")
        self.assertEqual(r["kind"], "vm")

    def test_small_state_machine_is_a_packed_loader(self):
        # most of the code sits outside the state machine, as in a file whose program is packed in data
        filler = "\n".join(f"local function f{i}(t) t.a{i} = (t.b or 0) + {i} * (t.c or 1) return t end" for i in range(60))
        self.assertIsNone(self.measure(f"{filler}\nlocal function load()\n{STATES}\nend\nload()"))

    def test_score_scale(self):
        self.assertEqual(vmspeed.score(1), 10)
        self.assertEqual(vmspeed.score(10), 5)
        self.assertEqual(vmspeed.score(1000), 0)


if __name__ == "__main__":
    unittest.main()
