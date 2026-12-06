# Umbra
View the rankings at https://obfuscator.tech/roblox

Umbra is an open benchmark for Lua obfuscators. One Claude agent per obfuscator reads
three of its outputs and answers a fixed checklist, quoting the code for every claim.
A script checks each quote against the file and turns the answers into points on six
axes. The agent never gives a score, and no sample is ever run.

## Ranking

Rubric `agent-2`, Roblox (Luau), three samples per obfuscator. Each axis is 0-10.
Overall is the weighted mean times 10 (Speed counts three times, Size & variety half),
plus up to 5 points when the agent could not recover the program.
How every point is earned is in [docs/methodology.md](docs/methodology.md).

## What is in the repository

| Path | Contents |
|---|---|
| `samples/<group>/` | The 48 graded samples, three per obfuscator, named by hash. |
| `layers/<group>/` | The VMs of 8 packed loaders, unpacked statically by `umbra unpack`. |
| `grades/<group>.json` | The agents' checklist answers, with any reviewer corrections. |
| `umbra/` | Scoring (`agent_grades.py`, which also holds the agent's brief), the API runner (`grade.py`), the static speed count (`vmspeed.py`), the unpacker (`layers.py`) and the page template. |
| `docs/methodology.md` | What is measured and how each answer turns into points. |

## Setup

You need Python 3.11 or later and `luau-compile` from
[Luau 0.729](https://github.com/luau-lang/luau/releases/tag/0.729) on your PATH. Speed is
counted from its bytecode listings, so another Luau release can shift Speed slightly.

```sh
git clone https://github.com/bytepenguin1/Umbra.git
cd Umbra
python -m venv .venv
.venv/bin/pip install -e .        # Windows: .venv\Scripts\pip install -e .
```

Install from the clone (`-e`): Umbra reads `samples/`, `layers/` and `grades/` from it.

## Reproduce the ranking

```sh
umbra score
```

This scores the shipped grades with no API calls and writes `results/all-results.json`
(every obfuscator in rank order), `results/<group>.json` and `results/ranking.html` (the
charts). The means must match the table above exactly;
`python -m unittest tests.test_reproduce` checks that.

## Grade again with Claude

Using `claude-sonnet-5-5` with an Anthropic API key is recommended. Create a key in the
[Claude Console](https://console.anthropic.com/settings/keys) and set it in your shell:

```sh
export ANTHROPIC_API_KEY=sk-ant-...        # PowerShell: $env:ANTHROPIC_API_KEY = "sk-ant-..."
```

Signing in with `ant auth login` (the Anthropic CLI) works too. Then grade one or more
obfuscators by their group name:

```sh
umbra grade luraph
umbra grade centurion moonveil --model claude-sonnet-5-5
```

For each group, Umbra uploads the three samples and any unpacked layers to Anthropic's
code-execution sandbox, which has no internet. It gives the agent the same brief the
published grades used and saves the answers to `grades/<group>.json`, with the serving
model and token usage under `run`. Then it rescores everything. If the model declines a
request, the API re-runs it on Anthropic's recommended fallback model, and `run.model`
names every model that served the grade.

A fresh grade will be close to the published one but not identical, because agent runs
differ and fresh grades carry no reviewer corrections. Restore the published grades with
`git checkout grades/`.

Cost: each group is one long agent session of up to about 80 sandbox commands over three
files of up to 1.5 MB. Claude Sonnet 5.5 costs $2 per million input tokens, $10 per million
output tokens and $0.10 per million cached input tokens; sandbox time is free for 1,550
hours a month, then $0.05 an hour. Grade one group first and check the token counts it
prints before grading all 16.

## Add an obfuscator

1. Put three of its outputs in `samples/<group>/` and add the group to `GROUPS` in
   `umbra/ranking.py`.
2. If its loader packs the VM (base85, then LZMA or Zstd, no key), run `umbra unpack <group>`.
3. Run `umbra grade <group>`.

## Safety

No sample is executed, on your machine or in the sandbox. Locally, Umbra only compiles the
samples with `luau-compile` and lupa's Lua 5.1 and 5.4 compilers to check their syntax.

## Credits

Samples come from [terrorlua/obfuscator-samples](https://github.com/terrorlua/obfuscator-samples),
except Centurion's, which were built for this benchmark (see the methodology).

## License

MIT, for Umbra's code. The samples are third-party files included so the results can be
reproduced; the MIT license does not cover them.
