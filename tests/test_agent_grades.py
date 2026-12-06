import unittest

from umbra import agent_grades, layers


def ev(file, data, text):
    return {"file": file, "offset": data.index(text.encode()), "quote": text}


class AgentGradeTests(unittest.TestCase):
    def test_quotes_opt_out_and_points(self):
        a = b'local P,T={},9 while true do n=_[u] if 164<=n then L[V[u]]=L[O[u]] elseif n==3 then s=(O[u]-P[2])%T;_[u]=s end end ' \
            b'ba={function() game:GetService("Players"):Kick("Stop Skidding") end}'
        b = b'while true do n=_[u] if 9>n then L[V[u]]=L[O[u]] end end'
        files = {"a.lua": a, "b.lua": b}
        no = {"answer": False, "evidence": [], "note": ""}
        answers = {
            "logic_form": {"answer": "bytecode_vm", "evidence": [ev("a.lua", a, "while true do n=_[u] if 164<=n")]},
            "dispatch": {"answer": "opcode_tree", "evidence": []},
            "operand_decoding": {"answer": "decoded_at_run_time", "evidence": [ev("a.lua", a, "s=(O[u]-P[2])%T;_[u]=s")]},
            "fused_handlers": {"answer": True, "evidence": [{"file": "a.lua", "offset": 0, "quote": "not in the file"}]},
            "duplicate_handlers": no, "loader_flattened": no,
            "bytecode_cipher": {"answer": "encoding_only", "evidence": []},
            "string_cipher": {"answer": "single_key", "evidence": [ev("a.lua", a, "s=(O[u]-P[2])%T")]},
            "static_decode": {"answer": "decoded", "decoded": [], "evidence": []},
            "opt_out": {"items": [{"file": "a.lua", "start": a.index(b"ba={"), "end": len(a), "quote": "ba={function()"}]},
            "exposed_plaintext": {"items": ["Stop Skidding"]},
            "exposed_checks": {"items": []},
            "recovery": {"scope": "wrapper_only"},
        }
        mutation = {"opcode_numbering_differs": {"answer": True, "evidence": [ev("a.lua", a, "if 164<=n then L[V[u]]"), ev("b.lua", b, "if 9>n then L[V[u]]")]},
                    # same code with other numbers: a loader claim needs a different shape, not just two files
                    "loader_differs": {"answer": True, "evidence": [ev("a.lua", a, "L[V[u]]=L[O[u]]"), ev("b.lua", b, "L[V[u]]=L[O[u]]")]},
                    "key_stages": {"items": [{"stage": "operands", "same_in_all": False, "evidence": [ev("a.lua", a, "L[V[u]]=L[O[u]]")]}]}}
        problems = []
        axes, reasons, exposed, scope = agent_grades.score_sample("a.lua", answers, mutation, files, problems)
        # VM 4 + run-time operands 2; fused rejected (quote missing). Protection: single key 2 + no exposure 3 +
        # wrapper-only recovery 3; text in the author's opt-out region is not exposure. Anti-tamper: nothing
        # readable 4. Variety: only the two-file opcode claim counts (1), times the strength of the rest
        # (8 + 6 + 0) / 3 / 10. Speed is never measured here. Overall: variety weighs half.
        self.assertEqual(axes, {"speed": None, "protection": 8, "anti_tamper": 4, "vm_strength": 6, "tooling": 0,
                                "variety": 0.5}, reasons)
        self.assertEqual(agent_grades.overall(axes), round(10 * (8 + 4 + 6 + 0 + 0.5 * 0.5) / 4.5, 2))
        # the program was not recovered: extra Overall points on top of the mean (half for one recovered action)
        self.assertEqual(agent_grades.overall(axes, scope), round(10 * (8 + 4 + 6 + 0 + 0.5 * 0.5) / 4.5 + 5, 2))
        self.assertEqual(agent_grades.overall(axes, "partial_application"), round(agent_grades.overall(axes) + 2.5, 2))
        self.assertEqual(agent_grades.overall(axes, "application"), agent_grades.overall(axes))
        self.assertEqual(exposed, [])
        self.assertTrue(any("fused_handlers" in p for p in problems))
        self.assertTrue(any("loader_differs" in p for p in problems))
        self.assertTrue(any("key stage" in p for p in problems))

    def test_variety_counts_reshaped_loaders_rewriting_and_changing_keys(self):
        a = b'local s=X:byte(i)~K[i%7] while true do n=_[u] if 3<=n then L[V[u]]=L[O[u]] _[u]=(O[u]+7)%256 end end'
        b = b'local s=(X:sub(i,i)):byte()-K[(i*3)%11]%255 while true do n=_[u] if 9>n then L[V[u]]=L[O[u]] end end'
        files = {"a.lua": a, "b.lua": b}
        vm = {"answer": "bytecode_vm", "evidence": [ev("a.lua", a, "while true do n=_[u]")]}
        answers = {"logic_form": vm, "rewriting": {"answer": "once", "evidence": [ev("a.lua", a, "_[u]=(O[u]+7)%256")]},
                   "static_decode": {"answer": "decoded", "evidence": []}, "opt_out": {"items": []},
                   "exposed_plaintext": {"items": []}, "exposed_checks": {"items": []}, "recovery": {"scope": "unknown"}}
        mutation = {"loader_differs": {"answer": True, "evidence": [ev("a.lua", a, "local s=X:byte(i)~K[i%7]"),
                                                                    ev("b.lua", b, "local s=(X:sub(i,i)):byte()-K[(i*3)%11]%255")]},
                    "key_stages": {"items": [
                        {"stage": "text", "same_in_all": False, "evidence": [ev("a.lua", a, "~K[i%7] while"), ev("b.lua", b, "-K[(i*3)%11]%255")]},
                        {"stage": "operands", "same_in_all": True, "evidence": [ev("a.lua", a, "L[V[u]]=L[O[u]]"), ev("b.lua", b, "L[V[u]]=L[O[u]]")]}]}}
        problems = []
        axes, reasons, _, _ = agent_grades.score_sample("a.lua", answers, mutation, files, problems)
        strength = (axes["protection"] + axes["vm_strength"] + axes["tooling"]) / 3
        # loader 3.5, rewrite once 1.5, 1 of 2 keyed stages 0.5, scaled by the strength of the rest
        self.assertEqual(axes["variety"], round((3.5 + 1.5 + 0.5) * strength / 10, 1), (reasons, problems))

    def test_partial_static_decode_keeps_the_hidden_share(self):
        self.assertEqual(agent_grades.decoded_share({"count_decoded": 19, "count_total": 144})[0], 19 / 144)
        self.assertEqual(agent_grades.decoded_share({"count_decoded": 30, "count_total": 30})[0], 1)
        self.assertEqual(agent_grades.decoded_share({})[0], 1)  # not counted: taken as everything
        answers = {"logic_form": {"answer": "readable_source", "evidence": []}, "opt_out": {"items": []},
                   "static_decode": {"answer": "decoded", "count_decoded": 19, "count_total": 144, "evidence": []},
                   "exposed_plaintext": {"items": []}, "exposed_checks": {"items": []}, "recovery": {"scope": "unknown"}}
        axes, _, _, _ = agent_grades.score_sample("a.lua", answers, {}, {"a.lua": b"return 1"}, [])
        self.assertEqual(axes["tooling"], round(agent_grades.STATIC_DECODE * 125 / 144, 1))

    def test_cipher_design_exposure_and_bruteforce(self):
        a = b'local k=X:byte(i)~S[(S[i]+S[j])%256] for r=1,4 do v=bxor(v,rol(v,7))*K end'
        loop = [ev("a.lua", a, "~S[(S[i]+S[j])%256]")]

        def stage(data, kind, **kw):
            return {"data": data, "kind": kind, "timing": "load", "heavy": False, "exposed": False,
                    "bruteforce": False, "key_bits": 128, "evidence": loop, **kw}
        problems = []
        # instructions: hidden mixing 2; strings: keystream readable outside the VM 1.5 / 2; separate keyed stages +0.5
        design, _ = agent_grades.cipher_score("a.lua", {"items": [
            stage("instructions", "mixing", timing="every_use", heavy=True), stage("strings", "keystream", exposed=True)]},
            {"a.lua": a}, problems)
        self.assertEqual(design, round((2 + 0.75) / 2 + 0.5, 2))
        # a 16-bit key is found by trying values: no key; an untraced routine claims nothing
        design, _ = agent_grades.cipher_score("a.lua", {"items": [
            stage("all", "keystream", key_bits=16, timing="every_use", heavy=True),
            stage("strings", "unknown", timing="every_use", heavy=True)]}, {"a.lua": a}, problems)
        self.assertEqual(design, 0)
        self.assertTrue(any("16-bit key" in p for p in problems))
        # separate keyed ciphers for code and for constants earn the bonus even when both keys are weak
        design, _ = agent_grades.cipher_score("a.lua", {"items": [
            stage("instructions", "fixed_key", key_bits=8), stage("constants", "fixed_key", key_bits=8)]}, {"a.lua": a}, [])
        self.assertEqual(design, agent_grades.SEPARATE)

    def test_a_readable_check_never_scores_below_none(self):
        a = b'while true do n=_[u] end if debug.info(1,"l")~=12 then while true do end end'
        base = {"logic_form": {"answer": "readable_source", "evidence": []}, "static_decode": {"answer": "decoded", "evidence": []},
                "opt_out": {"items": []}, "exposed_plaintext": {"items": []}, "recovery": {"scope": "unknown"}}
        check = {"file": "a.lua", "offset": a.index(b'if debug.info'), "quote": 'if debug.info(1,"l")~=12 then', "purpose": "line"}
        none, _, _, _ = agent_grades.score_sample("a.lua", {**base, "exposed_checks": {"items": []}}, {}, {"a.lua": a}, [])
        seen, _, _, _ = agent_grades.score_sample("a.lua", {**base, "exposed_checks": {"items": [check]}}, {}, {"a.lua": a}, [])
        self.assertGreaterEqual(seen["anti_tamper"], none["anti_tamper"])
        # a check that announces the detection hands the attacker a pointer: it scores below having none
        loud, _, _, _ = agent_grades.score_sample("a.lua", {**base, "exposed_checks": {"items": [{**check, "visible_error": True}]}},
                                               {}, {"a.lua": a}, [])
        self.assertLess(loud["anti_tamper"], none["anti_tamper"])

    def test_unpacked_layer_is_quotable_but_not_a_second_build(self):
        import hashlib
        import lzma
        import struct
        vm = b"".join(b"local k=%s " % hashlib.sha256(bytes([i])).hexdigest().encode() for i in range(64))
        raw = lzma.compress(vm, lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 0}])
        raw += b"\0" * (-len(raw) % 4)
        text = b"LPH!" + b"".join(bytes(33 + (w // 85 ** (4 - i)) % 85 for i in range(5))
                                  for (w,) in struct.iter_unpack("<I", raw))
        self.assertEqual(layers.unpack(b"return f([==[" + text + b"]==])")[:len(vm)], vm)
        files = {"a.lua": b"loader one", "a.layer.lua": b"interpreter", "b.lua": b"interpreter"}
        pair = lambda f: [{"file": "a.lua", "offset": 0, "quote": "loader one"}, {"file": f, "offset": 0, "quote": "interpreter"}]
        self.assertFalse(agent_grades.evidence_ok(files, pair("a.layer.lua"), need_files=2))
        self.assertTrue(agent_grades.evidence_ok(files, pair("b.lua"), need_files=2))

    def test_speed_counts_only_as_much_as_the_protection(self):
        speed = {"kind": "vm", "slowdown": 10, "dispatch": 6, "body": 4, "handlers": 9}
        base = {"static_decode": {"answer": "decoded", "evidence": []}, "opt_out": {"items": []},
                "exposed_plaintext": {"items": []}, "exposed_checks": {"items": []}, "recovery": {"scope": "wrapper_only"}}
        weak, _, _, _ = agent_grades.score_sample("a.lua", {**base, "logic_form": {"answer": "readable_source", "evidence": []}},
                                               {}, {"a.lua": b"return 1"}, [], speed=speed)
        # protection 6 (no exposure 3 + wrapper only 3), VM 0, tooling 0: 5 at 10x times 2/10
        self.assertEqual(weak["speed"], round(5 * (6 + 0 + 0) / 3 / 10, 1))
        self.assertEqual(agent_grades.overall({"speed": 10, "protection": 0}), round(10 * 10 * 3 / 4, 2))

    def test_environment_globals_are_not_exposure(self):
        a = b'local f=identifyexecutor local g=myHelper print(game:HttpGet("x"))'
        listing = "GETIMPORT R0 1 [identifyexecutor]\nGETGLOBAL R1 K2 ['myHelper']\nGETIMPORT R2 4 [print]\n"
        self.assertEqual(agent_grades.environment_names(listing), {"identifyexecutor", "myHelper", "print"})
        self.assertEqual(agent_grades.environment_names(listing + "SETGLOBAL R1 K2 ['myHelper']\n"), {"identifyexecutor", "print"})
        answers = {"logic_form": {"answer": "readable_source", "evidence": []}, "static_decode": {"answer": "decoded", "evidence": []},
                   "opt_out": {"items": []}, "exposed_plaintext": {"items": ["identifyexecutor", "myHelper", "loadstring"]},
                   "exposed_checks": {"items": []}, "recovery": {"scope": "unknown"}}
        _, _, exposed, _ = agent_grades.score_sample("a.lua", answers, {}, {"a.lua": a}, [], environment={"myHelper"})
        self.assertEqual(exposed, ["HttpGet"])

    def test_brief_lists_the_capped_samples(self):
        text = agent_grades.brief("ironbrew1")
        self.assertIn("0a9b7b521ec080e5.lua", text)
        self.assertNotIn("1591387a", text)


if __name__ == "__main__":
    unittest.main()
