# Umbra methodology

Umbra ranks Lua obfuscators by what a capable attacker with an AI can get out of their
output. No sample is ever run: every measurement is static, so every obfuscator is
measured the same way.

## Samples

Each obfuscator is graded on three samples, the first three by file name of the latest
version folder of [terrorlua/obfuscator-samples](https://github.com/terrorlua/obfuscator-samples)
(older Luraph versions use their own folders; folders split only by preset use the
strongest preset). They are in `samples/<group>/`. Centurion is not in that repository:
its three inputs are Roblox scripts written by a separate agent that chose their purpose
and reported nothing about them, so nobody picked inputs that suit an obfuscator, and
each was built for the Roblox platform with the strongest options. The sample repository
does not publish the scripts its samples were made from, so no grade compares a sample
with its original.

## Grading

One Claude agent per obfuscator gets the brief in `umbra/agent_grades.py` (`BRIEF`) and
the three samples, plus the unpacked layers of packed loaders (`layers/<group>/`, made
statically by `umbra/layers.py`). It reads the samples only as bytes, may re-implement
their decoders in Python, and must never execute them. It answers each checklist item
with quotes copied from the files, and writes its answers to `grades/<group>.json`. The
agent never gives a score.

`umbra grade` runs the agent through the Claude API: `claude-sonnet-5-5` by default, in
Anthropic's code-execution sandbox, which has no internet; the only benchmark files in
it are the uploads. A request the model declines is re-run server-side on Anthropic's recommended
fallback model; the grade file records which model served it under `run`. The published
grades were made by Claude Sonnet 5.5 agents in Claude Code with the same brief, and
their transcripts were audited.

A reviewer may correct an answer that breaks a definition in the brief; the correction
is written into the grade file ("Reviewer: changed from ...") and the same rule is applied
to every obfuscator. Fresh agent runs differ: a second, independent run of the top five
gave means 0.98 points apart on average (2.94 at most), so the order of entries a point or
two apart is within grading noise.

## Scoring (rubric `agent-2`)

`umbra/agent_grades.py` scores the grades. The agent answers a fixed checklist with quotes; the script verifies every quote against the sample bytes and
turns the answers into six axes scored 0-10. Overall is the weighted mean of the
measured axes, times 10: Speed counts three times, because every script pays it on every
run, and Size & variety counts half. Speed and Size & variety are both scaled by the mean
of protection, VM strength and tooling over 10: running fast or varying a lot is worth
little when the code it protects is weakly protected. On top of the mean, a sample earns
extra Overall points when the agent could not recover the program: 5 when it established
only the obfuscator's wrapper or nothing, 2.5 when it found one program action, 0 when it
found the program's behavior (two or more actions). That is the end result of the attack
the benchmark runs; the 3 recovery points inside Protection share a sum that tops out at
10, so on their own they cannot lift the samples that already hide everything else.

- Speed: counted, not timed (`umbra/vmspeed.py`). No sample is run, Centurion's
  builds included, so every obfuscator is measured the same way. Each sample
  is compiled with `luau-compile --text -O2` (compile only). The interpreter is the loop
  that compares one register, or a value computed from it, with the most numeric
  constants. A VM loop (one that fetches its next opcode) wins over a state machine,
  because a state machine next to a VM is its loader; without a VM, a state machine
  counts only if its function holds at least half the compiled code. Each handler costs the Luau instructions from the loop head through the
  compare tree (dispatch), plus the fewest instructions from the handler back to the
  head. A VM fetches its next opcode from a table, and one VM instruction stands for
  about one Luau instruction, so its slowdown is the median of dispatch + handler. A
  state machine jumps between blocks of the original code, so each handler's cost is
  divided by its instructions that are not the state change and jump. The score is
  10 - 5 x log10(slowdown): 10 at 1x, 5 at 10x, 0 at 100x. The median handler is used
  because opcode frequencies are unknown without running the program, and calls are
  counted as one instruction. A sample whose VM is packed until load (base85, then LZMA
  or Zstd, with no key) is unpacked statically by `umbra/layers.py`, and its VM is counted
  in the unpacked layer. The agents quote that layer like the sample itself; a sample and
  its layer are one build, so they never make a two-file claim. A packed VM that cannot be
  unpacked takes the mean of the obfuscator's other samples. Plaintext behind the packing
  is not exposure: reading it takes a decode, which static decode already scores. Output size is not
  scored: the sample repo does not publish the scripts its samples were made from, and
  some obfuscators ship their VM inside a string while others compile the program into
  code, so neither total size nor loader size compares fairly.
- Protection: string encryption (encoding 1, one key 2, per-string key 3, decrypted at
  use 4), exposed plaintext (none 3, 1-2 items 2, 3-9 items 1) and blind recovery
  (wrapper only 3, one program action 1.5, the program's behavior 0; also counted
  in the Overall bonus above).
- Anti-tamper: every sample gets 4 for checks that could sit inside its encrypted code,
  where nobody can read them; integrity values mixed into keys or state add 6, and
  visible-failure checks add 1. A readable check never scores below having none, unless
  it reports the detection with a visible message (error or Kick text such as "Tamper
  Detected!", an error code): that tells the attacker what was caught and where, and costs
  2. The runtime's own line information in errors is not counted. Decoder self-checks (a
  payload length compared with the stored size) are format checks, not anti-tamper.
- VM strength: bytecode VM 4 (flattened source 2), computed dispatch 1.5 (handler table
  0.5), operands decrypted at run time with a key 2 (decrypted at load or rewritten
  with literal values 0.5), fused multi-operation handlers 1.5, duplicate handlers 0.5
  (an AI maps two opcodes doing the same thing by meaning, so duplicates add little).
- Tooling resistance: up to 5 for the strings a static decoder cannot recover at once: 5
  when nothing decodes, 5 x the share still hidden when only some decode (the agent counts
  recovered and total string records), 0 when everything decodes or nothing was counted.
  This is the one attack the benchmark actually runs, so it weighs the most. Plus the
  cipher design (up to 2.5, below), a flattened loader 1.5, and syntax only Luau parses 1
  (0.5 when only Lua 5.1 rejects it): it breaks old Lua 5.1 tools, not Luau-aware tools or AI. Decoded text is not trusted as the program's:
  Centurion 26.2 stores a share of its string records unencrypted, and a blind check
  against the hidden inputs (counts only) found many of them in no input at all.
- Cipher design (part of tooling): the agent lists every stage that hides the program's
  data, with its kind, where its key comes from and how many key bits an attacker would have
  to guess. A stage scores by kind: a keyless encoding 0, a fixed or short repeating key 0.5,
  a keystream 1.5, a real cipher (rounds of nonlinear mixing, an S-box, RC4, ChaCha, XXTEA) 2.
  A stage whose routine and key are plain Lua outside the VM, so they can be copied out and
  run, counts half. A stage whose key can be found by trying values (32 bits or fewer, or one
  known plaintext such as a global name gives it) counts as no key. A stage whose kind needs
  both its routine and the call that feeds it data quoted; when either is missing, as with a
  decryptor that runs inside the VM, it is "unknown" and claims nothing. The design score is
  the mean of the best stage on instructions and the best on strings or constants, plus 0.5
  when the code and the data each have a keyed cipher of their own: breaking one does not
  open the other. The bonus counts even when a key is weak, since that already costs the
  stage its strength points.
- Ciphers cost Speed nothing. Speed is the static count alone: whether a cipher stage is
  "heavy" is an agent's judgment, and two independent grading runs of the top five disagreed
  on it by up to 0.9 Speed points, which Speed's triple weight turned into up to 3.6 Overall
  points. Operand decoding inside the handlers is still counted, as part of the handler bodies.
- Size & variety: what someone, or an AI, who wrote a decoder for one build must redo for
  the next. Handler text is not counted: matching handlers by what they do is cheap work
  for an AI, so reworded handlers say little. The scored parts are a loader built
  differently (alphabet, decode layers, compression, deserializer layout: 3.5), a changed
  operand layout or operand formula (2), opcode renumbering (1), and instructions rewritten
  in memory while running (once 1.5, repeatedly 2.5). One more point is split across the
  keyed stages by the share whose key changes per build, so a stage with a static key
  earns nothing. Every build-to-build claim needs verified quotes from two samples, and
  the loader and operand claims must quote code that differs beyond names and numbers.
  Varying a weak method protects little, so the total is multiplied by the strength of the
  rest (mean of protection, VM strength and tooling, over 10), and the axis counts half in
  Overall. Size is not measured, for lack of originals.

Samples whose program is not in the file are not graded: one Luraph v15.2 sample
(`776fcb7d`) only loads a buffer passed in at run time, so the next sample in order
replaces it.

Exposed plaintext does not count names of globals the program reads from its
environment (`game`, `workspace`, `Instance`, `identifyexecutor`, `loadstring` and every
global the compiled file reads without assigning it), in any form: the runtime has to hand
over the real global, so hiding its name protects nothing.

Code the script author left unprotected on purpose (for example `IB_NO_VIRTUALIZE`
blocks) is not counted against the obfuscator. A reviewer may correct an answer that
breaks a definition; the correction is written into the grade file's note.

## Reproducing

`umbra score` scores the shipped grades with no API calls and writes `results/`. It must
give exactly the published means (`tests/test_reproduce.py` checks them). Speed is
counted from `luau-compile --text` listings, so use Luau 0.729, the release CI uses.
