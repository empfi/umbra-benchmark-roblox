"""Grade obfuscators with a Claude agent through the Claude API (`umbra grade`).

The agent gets agent_grades.BRIEF and the group's samples (plus any unpacked layers) in Anthropic's
code-execution sandbox, which has no internet. It answers the checklist and copies its JSON out through
$OUTPUT_DIR; this module saves that file as grades/<group>.json, with the model and token usage under "run".
`umbra score` turns it into points.
"""

from datetime import datetime, timezone

import anthropic

from . import agent_grades, layers

MODEL = "claude-sonnet-5-5"
TOOLS = [{"type": "code_execution_20260521", "name": "code_execution"}]
FALLBACK = "server-side-fallback-2026-07-01"  # a declined request is re-run on Anthropic's recommended model
USAGE = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")


def echo(content):
    """The paused assistant turn to send back. Before a mid-output fallback block the API accepts only text,
    the fallback block itself and server tool calls that have their results; the rest goes back as is."""
    cut = max((i for i, b in enumerate(content) if b.type == "fallback"), default=-1)
    answered = {getattr(b, "tool_use_id", None) for b in content}
    return [b for i, b in enumerate(content) if i > cut or b.type in ("text", "fallback")
            or b.type.endswith("_tool_result") or (b.type == "server_tool_use" and b.id in answered)]


def outputs(content):
    """file_ids of the files the agent left in $OUTPUT_DIR."""
    for b in content:
        if b.type == "bash_code_execution_tool_result" and b.content.type == "bash_code_execution_result":
            yield from (f.file_id for f in b.content.content or [])


def grade(client, group, model=MODEL):
    paths = agent_grades.files_for(group) + sorted((layers.LAYERS / group).glob("*" + agent_grades.LAYER))
    uploads = [client.files.upload(file=p) for p in paths]
    usage, served, found = dict.fromkeys(USAGE, 0), [], []
    try:
        content = [{"type": "text", "text": agent_grades.brief(group)},
                   *({"type": "container_upload", "file_id": u.id} for u in uploads)]
        messages, extra = [{"role": "user", "content": content}], {}
        while True:
            with client.beta.messages.stream(model=model, max_tokens=64000, thinking={"type": "adaptive"},
                                             tools=TOOLS, messages=messages, cache_control={"type": "ephemeral"},
                                             betas=[FALLBACK], fallbacks="default", **extra) as stream:
                response = stream.get_final_message()
            if response.container:
                extra["container"] = response.container.id
            for key in USAGE:
                usage[key] += getattr(response.usage, key, 0) or 0
            if response.model not in served:
                served.append(response.model)
            found += outputs(response.content)
            if response.stop_reason == "refusal":
                details = getattr(response, "stop_details", None)
                raise SystemExit(f"{group}: the model declined ({details and details.category}): "
                                 f"{details and details.explanation}")
            if response.stop_reason != "pause_turn":
                break
            if messages[-1]["role"] == "assistant":  # a turn paused again: it is still one assistant turn
                messages[-1]["content"] += echo(response.content)
            else:
                messages.append({"role": "assistant", "content": echo(response.content)})
        names = [f for f in found if client.files.retrieve_metadata(f).filename == f"{group}.json"]
        if not names:
            raise SystemExit(f"{group}: the agent stopped ({response.stop_reason}) without copying {group}.json "
                             f"to $OUTPUT_DIR. Container {extra.get('container')}.")
        raw = client.files.download(names[-1]).read()
        expected = sorted(p.name for p in agent_grades.files_for(group))
        try:
            grades = agent_grades.read_grades(raw)
            ok = isinstance(grades, dict) and sorted(grades.get("samples") or {}) == expected
        except ValueError:
            ok = False
        if not ok:  # keep what was paid for, out of the way of `umbra score`
            keep = agent_grades.GRADES / f"{group}.json.rejected"
            keep.write_bytes(raw)
            raise SystemExit(f"{group}: the agent's file is not a grade for {expected}; saved as {keep}.")
        grades["run"] = {"model": ", ".join(served), "requested_model": model, "stop_reason": response.stop_reason,
                         "usage": usage, "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        agent_grades.write_report(agent_grades.GRADES / f"{group}.json", grades)
        return grades
    finally:
        for u in uploads:
            client.files.delete(u.id)


def main(groups, model=MODEL):
    client = anthropic.Anthropic()  # ANTHROPIC_API_KEY, or the sign-in from `ant auth login`
    for group in groups:
        print(f"Grading {group} with {model}...", flush=True)
        try:
            run = grade(client, group, model)["run"]
        except anthropic.CredentialsError as error:
            raise SystemExit(f"No Claude API credentials: set ANTHROPIC_API_KEY or run `ant auth login`. ({error})")
        print(f"  served by {run['model']}; tokens: " + ", ".join(f"{k} {v:,}" for k, v in run["usage"].items()))
