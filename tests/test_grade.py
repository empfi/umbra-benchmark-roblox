import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock

from umbra import agent_grades, grade


class FakeStream:
    def __init__(self, message):
        self.message = message

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get_final_message(self):
        return self.message


class FakeClient:
    """Two turns: the first pauses after a command that left the grade in $OUTPUT_DIR, the second ends."""

    def __init__(self, grade_json):
        self.calls, self.deleted, self.grade_json = [], [], grade_json
        usage = NS(input_tokens=10, output_tokens=5, cache_creation_input_tokens=0, cache_read_input_tokens=7)
        result = NS(type="bash_code_execution_result", content=[NS(type="bash_code_execution_output", file_id="out1")])
        self.replies = [
            NS(stop_reason="pause_turn", model="claude-sonnet-5-5", usage=usage, container=NS(id="cont1"),
               content=[NS(type="server_tool_use", id="t1"),
                        NS(type="bash_code_execution_tool_result", tool_use_id="t1", content=result)]),
            NS(stop_reason="end_turn", model="claude-sonnet-5-5", usage=usage, container=NS(id="cont1"),
               content=[NS(type="text", text="done")]),
        ]
        self.files = NS(upload=lambda file: NS(id=f"up-{file.name}"), delete=self.deleted.append,
                        retrieve_metadata=lambda fid: NS(filename="ironbrew1.json"),
                        download=lambda fid: NS(read=lambda: self.grade_json))
        self.beta = NS(messages=NS(stream=self.stream))

    def stream(self, **kwargs):
        self.calls.append({**kwargs, "messages": [dict(m) for m in kwargs["messages"]]})
        return FakeStream(self.replies[len(self.calls) - 1])


class GradeTest(unittest.TestCase):
    def test_resumes_a_paused_turn_and_saves_the_grade(self):
        names = [p.name for p in agent_grades.files_for("ironbrew1")]
        client = FakeClient(json.dumps({"group": "ironbrew1", "samples": {n: {} for n in names}}).encode())
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(agent_grades, "GRADES", Path(tmp)):
            grade.grade(client, "ironbrew1")
            saved = json.loads(Path(tmp, "ironbrew1.json").read_text(encoding="utf-8"))
        first, second = client.calls
        self.assertNotIn("container", first)
        self.assertEqual(second["container"], "cont1")
        self.assertEqual([m["role"] for m in second["messages"]], ["user", "assistant"])
        self.assertEqual(len([b for b in first["messages"][0]["content"] if b["type"] == "container_upload"]), 3)
        self.assertEqual(saved["run"]["usage"]["cache_read_input_tokens"], 14)
        self.assertEqual(saved["run"]["model"], "claude-sonnet-5-5")
        self.assertEqual(sorted(client.deleted), sorted(f"up-{n}" for n in names))

    def test_keeps_a_wrong_file_out_of_the_grades(self):
        client = FakeClient(b'{"samples": {"other.lua": {}}}')
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(agent_grades, "GRADES", Path(tmp)):
            with self.assertRaises(SystemExit):
                grade.grade(client, "ironbrew1")
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ["ironbrew1.json.rejected"])
        self.assertEqual(len(client.deleted), 3)

    def test_echo_after_a_fallback(self):
        content = [NS(type="thinking"), NS(type="server_tool_use", id="a"), NS(type="text"),
                   NS(type="server_tool_use", id="b"), NS(type="bash_code_execution_tool_result", tool_use_id="b"),
                   NS(type="fallback"), NS(type="thinking")]
        kept = [b.type + getattr(b, "id", "") for b in grade.echo(content)]
        self.assertEqual(kept, ["text", "server_tool_useb", "bash_code_execution_tool_result", "fallback", "thinking"])


if __name__ == "__main__":
    unittest.main()
