"""
Tests for the v12 SAST-negative Track 2 Soft LLM Screen upgrade:
  1. Pseudo-SAST anchor extraction, line snapping, Joern single-line targeting,
     KB-gated CWE hint, and Prosecutor/Board handoff.
  2. Running Track 2 screen ONLY on SAST-negative functions (0 calls on SAST hits)
     while keeping the standalone `llm_context` baseline decoupled, with 0.40 cutoff.
  3. SAST blind-spot prompt specialization.
  4. Inline 2-step Guard Check ordering & guard-held score cap.
  5. Offline cross-file 1-hop callee signature extraction from companion files.
  6. Downstream fixes: `TRACK2_STRICT` for `request.*`/`self.*` and Fusion `static_strength`.
"""

import json

import pytest

from hackersec.analysis.schema import Finding


def _finding(tool="semgrep", line=10, cwe="CWE-89", severity="high", rule="r", message="m", snippet=None):
    return Finding(
        job_id="t", file_path="/x/app/views.py", line_start=line, line_end=line, rule_id=rule,
        tool=tool, severity=severity, message=message, cwe_ids=[cwe] if cwe else [],
        code_snippet=snippet,
    )


# ── Proposal #3 & #4: Prompt specialization & 2-step Guard Check ───────────

class TestScreenPromptAndParser:
    CODE = (
        "def delete_doc(request, doc_id):\n"
        "    doc = Doc.objects.get(id=doc_id)\n"
        "    doc.delete()\n"
        "    return {'ok': True}"
    )

    def test_prompt_specializes_for_sast_blind_spots_and_orders_guard_before_score(self):
        from hackersec.analysis.llm.screen import build_screen_prompt

        prompt = build_screen_prompt("delete_doc", "  10| def delete_doc(request, doc_id):", context="callee ctx")
        assert "ALREADY been scanned" in prompt
        assert "Missing authorization" in prompt
        assert "IDOR" in prompt
        assert "[UNTRUSTED_CODE_START]" in prompt and "[UNTRUSTED_CODE_END]" in prompt
        # Schema key order must force guard inspection BEFORE p_vulnerable / verdict.
        idx_risky = prompt.index('"risky_operation"')
        idx_guard = prompt.index('"existing_guard"')
        idx_fails = prompt.index('"why_guard_fails"')
        idx_p = prompt.index('"p_vulnerable"')
        idx_verdict = prompt.index('"verdict"')
        assert idx_risky < idx_guard < idx_fails < idx_p < idx_verdict

    def test_parser_grounds_exact_anchor_and_snaps_off_by_one_line(self):
        from hackersec.analysis.llm.screen import parse_screen_response

        # Model says line 13, but `doc.delete()` is actually on line 12 (start=10).
        raw = json.dumps({
            "risky_operation": "Deletes document without checking owner",
            "target_line": 13,
            "code_span": "13| doc.delete()",
            "untrusted_input": "doc_id",
            "existing_guard": "none",
            "why_guard_fails": "No ownership or permission check verifies request.user owns doc",
            "suspected_cwe": "CWE-863",
            "p_vulnerable": 0.82,
            "verdict": "VULNERABLE",
        })
        parsed = parse_screen_response(raw, self.CODE, start_line=10, end_line=13)
        assert parsed["status"] == "success"
        assert parsed["anchor_grounded"] is True
        assert parsed["target_line"] == 12
        assert parsed["code_span"] == "doc.delete()"
        assert parsed["untrusted_input"] == "doc_id"
        assert parsed["suspected_cwe"] == "CWE-863"
        assert parsed["p_vulnerable"] == 0.82
        assert parsed["guard_capped"] is False

    def test_parser_caps_score_when_guard_holds(self):
        from hackersec.analysis.llm.screen import GUARD_HELD_SCORE_CAP, parse_screen_response

        patched_code = (
            "def delete_doc(request, doc_id):\n"
            "    doc = Doc.objects.get(id=doc_id)\n"
            "    if doc.owner != request.user: raise PermissionError()\n"
            "    doc.delete()"
        )
        raw = json.dumps({
            "risky_operation": "Deletes document",
            "target_line": 13,
            "code_span": "doc.delete()",
            "untrusted_input": "doc_id",
            "existing_guard": "if doc.owner != request.user: raise PermissionError()",
            "why_guard_fails": "guard holds",
            "suspected_cwe": "CWE-863",
            "p_vulnerable": 0.75,
            "verdict": "VULNERABLE",
        })
        parsed = parse_screen_response(raw, patched_code, start_line=10, end_line=13)
        assert parsed["guard_capped"] is True
        assert parsed["p_vulnerable"] <= GUARD_HELD_SCORE_CAP
        assert parsed["verdict"] == "NOT_VULNERABLE"

    def test_parser_handles_invalid_json_without_escalating(self):
        from hackersec.analysis.llm.screen import parse_screen_response

        parsed = parse_screen_response("not valid json", self.CODE, 10, 13)
        assert parsed["status"] == "failed_parsing"
        assert parsed["p_vulnerable"] == 0.0
        assert parsed["prediction"] == 0
        assert parsed["anchor_grounded"] is False


# ── Proposal #1: Pseudo-SAST anchor through enrichment & indictment ────────

class TestPseudoSastAnchorHandoff:
    SAMPLE = {"sample_id": "s1", "function": "delete_doc", "file": "/x/app/views.py", "line_start": 10, "line_end": 20}
    ANCHOR = {
        "anchor_grounded": True,
        "target_line": 14,
        "code_span": "doc.delete()",
        "untrusted_input": "doc_id",
        "risky_operation": "Deletes document without authorization check",
        "existing_guard": "none",
        "why_guard_fails": "No ownership check before doc.delete()",
        "suspected_cwe": "CWE-863",
    }

    def test_anchored_lead_kept_alongside_ast_findings_and_pins_single_line(self):
        from hackersec.evaluation.realworld import enrich_stage

        ast_other_line = [_finding("ast_sink", line=18, cwe="CWE-22", severity="low")]
        active = enrich_stage.active_findings(
            "llm_screen", [], ast_other_line, self.SAMPLE, "missing authz",
            anchor=self.ANCHOR, valid_cwes={"CWE-863", "CWE-22"},
        )
        screen_leads = [f for f in active if f.tool == "llm_screen"]
        assert len(screen_leads) == 1
        lead = screen_leads[0]
        # Single-line target for Joern backward slicing!
        assert lead.line_start == 14 and lead.line_end == 14
        assert lead.code_snippet == "doc.delete()"
        assert lead.cwe_ids == ["CWE-863"]
        assert "input=doc_id" in lead.message
        # AST finding on another line is also preserved.
        assert any(f.tool == "ast_sink" and f.line_start == 18 for f in active)

    def test_unverified_cwe_is_filtered_against_rag_kb(self):
        from hackersec.evaluation.realworld import enrich_stage

        lead = enrich_stage.screen_lead(
            self.SAMPLE, "suspicion", anchor={**self.ANCHOR, "suspected_cwe": "CWE-99999"},
            valid_cwes={"CWE-863", "CWE-89"},
        )
        assert lead.cwe_ids == []

    def test_indictment_surfaces_grounded_anchor_and_joern_flow(self):
        from hackersec.analysis.llm.function_prompter import (
            build_prosecutor_rebuttal_prompt,
            synthesize_screen_indictment,
        )
        from hackersec.evaluation.realworld import enrich_stage

        lead = enrich_stage.screen_lead(
            self.SAMPLE, "missing authz", anchor=self.ANCHOR, valid_cwes={"CWE-863"}
        )
        lead.cpg_context = {
            "cpg_status": "success",
            "taint_paths": [[{"line": 10, "code": "doc_id"}, {"line": 14, "code": "doc.delete()"}]],
            "unfiltered_taint_paths": [[{"line": 10, "code": "doc_id"}, {"line": 14, "code": "doc.delete()"}]],
            "sanitized_taint_paths": [],
            "unfiltered_flows": 1,
            "sanitized_flows": 0,
        }
        ind = synthesize_screen_indictment("missing authz", 0.82, [lead], anchor=self.ANCHOR)
        assert ind["finding_ids"] == ["F1"]
        assert ind["target_line"] == 14
        assert ind["code_span"] == "doc.delete()"
        assert ind["untrusted_input"] == "doc_id"
        assert "UNFILTERED FLOW" in ind["exploit_path"]

        reb = build_prosecutor_rebuttal_prompt(
            "delete_doc", "  14|     doc.delete()", [lead], ind,
            {"sanitization_evidence": "none found"}, track="llm_screen",
        )
        assert "Pseudo-SAST anchor: line 14" in reb
        assert "doc.delete()" in reb
        assert "suspected input: doc_id" in reb


# ── Proposal #2: 0.40 threshold & SAST-negative-only screen execution ──────

class TestThresholdGateAndRunnerDecoupling:
    def test_default_threshold_gate_at_0_40(self):
        from hackersec.evaluation.realworld import llm_screen

        assert llm_screen.RULE == "threshold"
        assert llm_screen.THRESHOLD == pytest.approx(0.40)
        assert llm_screen.gate_origin(False, 0, 0.40) == "llm_screen"
        assert llm_screen.gate_origin(False, 1, 0.39) is None
        assert llm_screen.gate_origin(True, 0, 0.10) == "sast"

    def test_runner_skips_screen_on_sast_hits_and_runs_screen_on_sast_misses(self, tmp_path, monkeypatch):
        from hackersec.evaluation.realworld import runner, sast_cache

        src = tmp_path / "views.py"
        src.write_text(
            "def delete_doc(request, doc_id):\n"
            "    doc = get_doc(doc_id)\n"
            "    doc.delete()\n",
            encoding="utf-8",
        )
        sample = {
            "sample_id": "s_t2", "pair_id": "p1", "dataset": "cvefixes",
            "label": 1, "kind": "vulnerable", "cwe": "CWE-863",
            "file": str(src), "path": "views.py", "function": "delete_doc",
            "line_start": 1, "line_end": 3,
        }

        class _StubClient:
            num_ctx = 8192

            def __init__(self):
                self.calls = []

            def generate(self, prompt, model=None, temperature=0.0, seed=42, max_tokens=400):
                self.calls.append(prompt)
                if "security screener" in prompt:
                    body = {
                        "risky_operation": "Deletes document without owner check",
                        "target_line": 3,
                        "code_span": "doc.delete()",
                        "untrusted_input": "doc_id",
                        "existing_guard": "none",
                        "why_guard_fails": "No ownership check before delete",
                        "suspected_cwe": "CWE-863",
                        "p_vulnerable": 0.45,
                        "verdict": "NOT_VULNERABLE",
                    }
                elif "You are the DEFENDER" in prompt:
                    body = {"sanitization_evidence": "none found", "mitigating_controls": "none",
                            "rebuttal": "concede", "safety_confidence": 0.2}
                elif "You are the PROSECUTOR" in prompt:
                    body = {"raw_path": "YES", "patch_verified": "NO", "input_parameter": "doc_id",
                            "state_line": "doc.delete()", "rebuttal": "doc_id reaches doc.delete() unguarded"}
                else:
                    body = {"verdict": "VULNERABLE", "confidence": 0.85, "finding_ids": ["F1"], "reasoning": "missing authz"}
                return {"llm_status": "success", "response": json.dumps(body), "prompt_tokens": 50, "completion_tokens": 25}

        # Disable baselines and external RAG/Joern for isolated unit test.
        monkeypatch.setattr(runner, "BASELINES", set())
        monkeypatch.setattr(runner, "USE_CPG", False)

        shared = object.__new__(runner.Shared)
        shared.rag = None
        shared.rag_lock = runner.threading.Lock()
        shared.valid_cwes = {"CWE-863"}
        shared.tau_recall = None
        shared.llm_context_scores = {}
        shared.joern = []

        from hackersec.analysis.llm.board import AdversarialBoard

        client = _StubClient()
        ev = object.__new__(runner.Evaluator)
        ev.client = client
        ev.model_judge = "stub"
        ev.models = ["stub"]
        ev.board = AdversarialBoard(client=client, mode="board")
        ev.index = 0
        ev.shared = shared
        ev.joern = None
        ev.joern_lock = None
        ev._checked_at = 0.0

        # 1) SAST-negative sample -> runs Track 2 screen (0.45 >= 0.40) -> escalates to Board with anchor!
        monkeypatch.setattr(sast_cache, "split_findings_for", lambda f: ([], [], {"semgrep": "ok"}))
        rec_t2 = ev.evaluate(sample, {"split": "test", "clean": True})
        assert rec_t2["status"] == "ok"
        assert rec_t2["gate_origin"] == "llm_screen"
        assert rec_t2["llm_screen"]["status"] == "success"
        assert rec_t2["llm_screen"]["target_line"] == 3
        assert rec_t2["llm_screen_p"] == 0.45
        assert rec_t2["tokens"]["screen"]["calls"] == 1
        assert rec_t2["board_pred"] == 1
        assert rec_t2["findings"][0]["tool"] == "llm_screen"
        assert rec_t2["findings"][0]["line"] == 3
        assert rec_t2["findings"][0]["cwe_ids"] == ["CWE-863"]

        # 2) SAST-positive sample -> skips Track 2 screen completely (0 screen calls)!
        client.calls.clear()
        sast_hit = [_finding("semgrep", line=3, cwe="CWE-89", severity="high")]
        sast_hit[0].file_path = str(src)
        monkeypatch.setattr(sast_cache, "split_findings_for", lambda f: (sast_hit, [], {"semgrep": "ok"}))
        rec_t1 = ev.evaluate(sample, {"split": "test", "clean": True})
        assert rec_t1["status"] == "ok"
        assert rec_t1["gate_origin"] == "sast"
        assert rec_t1["llm_screen"]["status"] == "skipped_sast"
        assert rec_t1["llm_screen_p"] is None
        assert rec_t1["tokens"]["screen"]["calls"] == 0
        assert not any("security screener" in p for p in client.calls)


# ── Proposal #5: Cross-file 1-hop callee signatures from companions ────────

class TestCrossFileCallees:
    def test_extracts_imported_callees_and_prioritizes_over_callers(self, tmp_path):
        from hackersec.analysis.llm import repo_context
        from hackersec.analysis.llm.context import context_code
        from hackersec.analysis.llm.evidence import check_sanitizer_evidence

        app = tmp_path / "app"
        app.mkdir()
        (app / "__init__.py").write_text("", encoding="utf-8")
        (app / "db.py").write_text(
            "def fetch_record(uid):\n"
            "    \"\"\"Fetch user row by raw SQL.\"\"\"\n"
            "    return cursor.execute(f'SELECT * FROM users WHERE id={uid}')\n",
            encoding="utf-8",
        )
        (app / "fs.py").write_text(
            "class SafeFS:\n"
            "    def write_user_file(self, path, data):\n"
            "        real = os.path.realpath(path)\n"
            "        if not real.startswith(BASE_DIR): raise ValueError()\n"
            "        open(real, 'wb').write(data)\n",
            encoding="utf-8",
        )
        (app / "unrelated_caller.py").write_text(
            "def fetch_record(uid):\n"
            "    return 'SHOULD NOT LEAK'\n",
            encoding="utf-8",
        )
        views_src = (
            "from .db import fetch_record\n"
            "from . import fs\n"
            "\n"
            "class Handler:\n"
            "    def update(self, uid, path, data):\n"
            "        row = fetch_record(uid)\n"
            "        self.fs.write_user_file(path, data)\n"
            "        return str(row).strip()\n"
        )
        (app / "views.py").write_text(views_src, encoding="utf-8")

        callees = repo_context.find_callees(tmp_path, "app/views.py", views_src, start=5, end=8)
        names = [(c["path"], c["name"]) for c in callees]
        assert ("app/db.py", "fetch_record") in names
        assert ("app/fs.py", "write_user_file") in names
        assert not any(c["path"] == "app/unrelated_caller.py" for c in callees)

        callers = {
            "call_sites": 1, "caller_files": 1,
            "sites": [{"path": "app/routes.py", "line": 20, "caller_line": 18,
                       "snippet": ["   18| def route():", "   20|     handler.update(u, p, d)"]}],
        }
        rendered = repo_context.render(None, callers, callees=callees)
        assert "Callees imported from other files" in rendered
        assert "SELECT * FROM users" in rendered
        assert rendered.index("Callees imported from other files") < rendered.index("Callers in other files")
        # Numbered callee lines are also groundable by check_sanitizer_evidence(context_code(...))!
        ev = check_sanitizer_evidence(context_code(rendered), "if not real.startswith(BASE_DIR): raise ValueError()")
        assert ev["grounded"] is True

    def test_find_callees_handles_chained_method_calls_at_same_offset(self, tmp_path):
        """Regression: chained calls like `foo().bar().baz()` share (lineno, col_offset)
        with `_dotted(f.value)` returning None on the outer call and str on the inner call."""
        from hackersec.analysis.llm import repo_context

        app = tmp_path / "app"
        app.mkdir()
        (app / "helper.py").write_text("def normalize(x):\n    return x.strip()\n", encoding="utf-8")
        src = (
            "from . import helper\n"
            "def f(raw):\n"
            "    return helper.normalize(raw).lower().strip()\n"
        )
        (app / "main.py").write_text(src, encoding="utf-8")
        callees = repo_context.find_callees(tmp_path, "app/main.py", src, start=2, end=3)
        assert [(c["path"], c["name"]) for c in callees] == [("app/helper.py", "normalize")]


# ── Downstream fixes: TRACK2_STRICT & Fusion static_strength ───────────────

class TestDownstreamTrack2Fixes:
    def test_track2_cited_accepts_request_and_self_inputs_in_body(self):
        from hackersec.analysis.llm.board import _track2_cited

        code = (
            "def post(self):\n"
            "    target = request.args.get('file')\n"
            "    return open(target).read()\n"
        )
        assert _track2_cited({"input_parameter": "request.args", "state_line": "return open(target).read()"}, code) is True
        assert _track2_cited({"input_parameter": "request.args.get('file')", "state_line": "return open(target).read()"}, code) is True
        # Hallucinated variable or `self` alone must still be rejected.
        assert _track2_cited({"input_parameter": "ghost_var", "state_line": "return open(target).read()"}, code) is False
        assert _track2_cited({"input_parameter": "self", "state_line": "return open(target).read()"}, code) is False

        code_self = (
            "def run(self):\n"
            "    os.remove(self.user_path)\n"
        )
        assert _track2_cited({"input_parameter": "self.user_path", "state_line": "os.remove(self.user_path)"}, code_self) is True

    def test_evidence_and_track2_cited_work_on_long_functions_over_200_chars(self):
        """Regression test for Python SequenceMatcher autojunk=True failing on >200-char snippets."""
        from hackersec.analysis.llm.board import _track2_cited
        from hackersec.analysis.llm.evidence import check_sanitizer_evidence

        filler = "\n".join(f"    val_{i} = process_item(user_id, {i})" for i in range(15))
        long_code = f"def delete_record(user_id):\n{filler}\n    db.execute_delete(user_id)\n"
        assert len(long_code) > 300
        ev = check_sanitizer_evidence(long_code, "db.execute_delete(user_id)", 0.9)
        assert ev["grounded"] is True
        assert _track2_cited({"input_parameter": "user_id", "state_line": "db.execute_delete(user_id)"}, long_code) is True

    def test_fusion_ignores_synthetic_llm_screen_finding_for_static_strength(self):
        from hackersec.evaluation.realworld import fusion

        record = {
            "findings": [{"tool": "llm_screen", "severity": "low"}],
            "board": {"defender_safety": 0.2, "evidence_grounded": False},
            "p_vulnerable": 0.85,
            "llm_screen_p": 0.80,
            "llm_context_p": 0.10,
        }
        x = fusion.features(record)
        assert x is not None
        # Uses SCREEN_STRENGTH_CAP * llm_screen_p (0.25 * 0.80 = 0.20), NOT 0.5 * 0.25 = 0.125!
        assert x[3] == pytest.approx(0.25 * 0.80)

    def test_report_telemetry_and_cost_include_screen_bucket(self):
        from hackersec.evaluation.realworld import report

        rows = [
            {
                "sample_id": "a", "pair_id": "p1", "label": 1, "kind": "vulnerable",
                "flagged": True, "board_ran": True, "gate_origin": "sast",
                "findings": [{"tool": "semgrep", "cpg_status": "success", "taint_paths": 1, "rag_hits": 2}],
                "board": {"votes": [{"verdict": "VULNERABLE"}], "evidence_grounded": False, "evidence_reason": "conceded",
                          "attacker_status": "success", "defender_status": "success"},
                "board_pred": 1, "board_override_pred": 1,
                "llm_screen": {"status": "skipped_sast"},
                "repo_context": {"status": "ok", "call_sites": 1, "cross_file_callees": 2, "entry_point": None},
                "tokens": {
                    "screen": {"prompt": 0, "completion": 0, "calls": 0},
                    "board": {"prompt": 1000, "completion": 200, "calls": 3},
                },
                "seconds": 10.0,
            },
            {
                "sample_id": "b", "pair_id": "p1", "label": 0, "kind": "fixed",
                "flagged": False, "board_ran": True, "gate_origin": "llm_screen",
                "findings": [{"tool": "llm_screen", "cpg_status": "success", "taint_paths": 1, "rag_hits": 2}],
                "board": {"votes": [{"verdict": "NOT_VULNERABLE"}], "evidence_grounded": True, "evidence_reason": "span_match",
                          "attacker_status": "success", "defender_status": "success"},
                "board_pred": 0, "board_override_pred": 0,
                "llm_screen": {"status": "success", "anchor_grounded": True, "guard_capped": False, "suspected_cwe": "CWE-863"},
                "repo_context": {"status": "ok", "call_sites": 0, "cross_file_callees": 1, "entry_point": "decorator"},
                "tokens": {
                    "screen": {"prompt": 500, "completion": 100, "calls": 1},
                    "board": {"prompt": 900, "completion": 150, "calls": 3},
                },
                "seconds": 12.0,
            },
        ]
        tel = report._telemetry(rows)
        assert tel["llm_screen"]["screened"] == 1
        assert tel["llm_screen"]["skipped_sast"] == 1
        assert tel["llm_screen"]["escalated"] == 1
        assert tel["llm_screen"]["anchor_grounded_rate"] == 1.0
        assert tel["llm_screen"]["track2_cpg_taint_found_rate"] == 1.0
        assert tel["repo_context"]["cross_file_callees_rate"] == 1.0

        cost = report._cost(rows)
        assert cost["screen"]["calls"] == 1
        assert cost["screen"]["total_tokens"] == 600
        assert cost["pipeline"]["total_tokens"] == 600 + 1200 + 1050
