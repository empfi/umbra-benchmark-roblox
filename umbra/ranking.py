"""The obfuscators in the ranking, the compile checks scoring uses, and the ranking page."""

import importlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
REPORTS = ROOT / "results"
TEMPLATE = Path(__file__).with_name("ranking.html")
HTML = REPORTS / "ranking.html"
PLATFORM = "Roblox (Luau)"
# samples/<group> holds the first three files, by name, of the latest version folder of
# https://github.com/terrorlua/obfuscator-samples (luraph151 to luraph147 are its older Luraph folders;
# folders split only by preset use the strongest preset; Luraph v15.2's 776fcb7d holds no payload and is
# left out). Centurion is not in that repo. Its inputs are three Roblox scripts written by a separate agent
# that chose their purpose and reported nothing about them, so nobody picked inputs that suit an obfuscator.
# Each is built for the Roblox platform with the strongest options (anti_tamper, intense_vm_generation,
# disable_line_information): 26.2 (centurion), the beta node v6.3.4 build 944a6567 (centurion634) and the
# last 26.1 commit 997c75e5 (centurion261). Outputs are named by hash, like the repo's.
GROUPS = {
    "centurion": ("Centurion", "26.2", None),
    "centurion261": ("Centurion", "26.1", None),
    "centurion634": ("Centurion", "v6.3.4", None),
    "luraph": ("Luraph", "v15.2", "Luraph/v15.2"),
    "luraph151": ("Luraph", "v15.1", "Luraph/v15.1"),
    "luraph150": ("Luraph", "v15.0", "Luraph/v15.0"),
    "luraph149": ("Luraph", "v14.9", "Luraph/v14.9"),
    "luraph148": ("Luraph", "v14.8", "Luraph/v14.8"),
    "luraph147": ("Luraph", "v14.7", "Luraph/v14.7"),
    "moonveil": ("MoonVeil", "2.0.26", "MoonVeil/2.0.26"),
    "wynfuscate": ("wYnFuscate", "2026Q3", "wYnFuscate/2026Q3"),
    "ironbrew1": ("IronBrew 1", "", "Ironbrew1"),
    "ironbrew3": ("IronBrew 3", "v0.248", "Ironbrew3/v0.248"),
    "lps": ("LPS", "v2", "LPS/v2"),
    "luaobfuscator": ("LuaObfuscator", "VM", "LuaObfuscator/VM"),
    "prometheus": ("Prometheus", "Strong", "Prometheus/Strong"),
    "mobius": ("Mobius", "", None),
}


def compiles(sample):
    """Whether Lua 5.1, Lua 5.4 (lupa) and Luau (luau-compile) accept the exact bytes. Nothing is run."""
    checks = {}
    for rt in ("lua51", "lua54"):
        try:
            mod = importlib.import_module("lupa." + rt)
            mod.LuaRuntime(encoding=None).compile(sample, mode="t")
            checks[rt] = True
        except ImportError:
            checks[rt] = None
        except mod.LuaSyntaxError:
            checks[rt] = False
    with tempfile.TemporaryDirectory(prefix="umbra-") as tmp:
        path = Path(tmp, "sample.luau")
        path.write_bytes(sample)
        compiler = shutil.which("luau-compile")
        checks["luau"] = None
        if compiler:
            proc = subprocess.run([compiler, "--null", str(path)], cwd=tmp, capture_output=True, timeout=300)
            checks["luau"] = proc.returncode == 0
    return checks


def chart_row(sample):
    overall = sample["overall"]
    row = {"name": sample["name"], "scores": {"overall": overall["lower"], "upper": overall["upper"]},
           "axes": sample["axes"]}
    recovery = sample.get("evidence", {}).get("blind_recovery")
    if recovery:
        row["recovery"] = recovery["scope"]
    return row


def render(reports, path=HTML):
    """Write the ranking page: the template with this run's reports in its data block."""
    html = TEMPLATE.read_text(encoding="utf-8")
    match, = re.finditer(r'(<script type="application/json" id="ranking-data">)(.*?)(</script>)', html, re.S)
    data = json.loads(match[2])
    for report in sorted(reports, key=lambda r: -(r["mean"]["lower"] or 0)):
        group = report["group"]
        data["groups"][group] = [chart_row(s) for s in report["samples"]]
        data["rubrics"][group] = report["rubric_version"]
        name, version, _ = GROUPS[group]
        data["entries"].append({"id": group, "name": name, "version": version, "mean": report["mean"]["lower"],
                                "axes": report.get("axes")})
    encoded = json.dumps(data, ensure_ascii=True, separators=(",", ":")).replace("<", "\\u003c")
    path.write_text(html[:match.start(2)] + encoded + html[match.end(2):], encoding="utf-8", newline="\n")
