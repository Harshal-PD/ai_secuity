"""
End-to-end tests for v12 pipeline monitoring, diagnostics, CLI inspection,
Docker defaults, and Colab notebook validity.
"""

import ast
import json
from pathlib import Path

import pytest


def _v12_records() -> list[dict]:
    """Synthetic v12 evaluation records spanning Track 1, Track 2, all 8 error buckets,
    rebuttal fields, stage timings, and cross-file callee metadata."""
    return [
        # 1. Track 1 SAST TP kept by Board
        {
            "sample_id": "s_t1_tp", "pair_id": "cvefixes:org__db:000000000001:app/db.py:run_query", "dataset": "cvefixes",
            "label": 1, "kind": "vulnerable", "cwe": "CWE-89", "split": "test", "clean": True,
            "pipeline": "v12-track2-screen-board", "status": "ok",
            "function": "run_query", "path": "app/db.py", "n_lines": 12,
            "n_findings": 1, "sast_pred": 1, "semgrep_pred": 1, "bandit_pred": 0, "ast_pred": 0, "codeql_pred": 0,
            "gate_origin": "sast", "board_candidate": 1, "llm_screen_pred": 0,
            "llm_screen_p": None, "llm_screen": {"status": "skipped_sast"},
            "board_pred": 1, "board_override_pred": 1, "p_vulnerable": 0.90, "vote_share": 1.0,
            "board": {
                "valid_votes": 1, "votes": [{"verdict": "VULNERABLE", "confidence": 0.90, "p_vulnerable": 0.90}],
                "judge_pred": 1, "verdict_source": "judge_votes", "gate_origin": "sast",
                "defender_safety": 0.15, "defender_evidence": "none found", "defender_matched_span": "",
                "defender_rebuttal": "conceded", "evidence_grounded": False, "evidence_reason": "conceded",
                "prosecutor_status": "success", "prosecutor_raw_path": True, "prosecutor_patch_verified": False,
                "prosecutor_rebuttal": "Raw SQL reaches execute()", "attacker_status": "success",
                "defender_status": "success", "judge_reasoning": "Direct SQL concat",
            },
            "findings": [{"tool": "semgrep", "severity": "high", "line": 10, "cwe_ids": ["CWE-89"],
                          "cpg_status": "success", "taint_paths": 1, "unfiltered_flows": 1, "sanitized_flows": 0, "rag_hits": 2}],
            "repo_context": {"status": "ok", "call_sites": 1, "cross_file_callees": 1, "callee_names": ["app/sql.py:exec_raw"], "entry_point": "decorator"},
            "stage_seconds": {"context": 0.1, "baselines": 0.0, "screen": 0.0, "cpg": 2.5, "rag": 0.2, "board": 6.0},
            "seconds": 8.8, "tokens": {"screen": {"prompt": 0, "completion": 0, "calls": 0}, "board": {"prompt": 1200, "completion": 250, "calls": 3}},
        },
        # 2. Track 1 SAST FP survived Board (and forms reversed pair? No, p_t1_ok has TP=1, FP=1 -> P-V)
        {
            "sample_id": "s_t1_fp", "pair_id": "cvefixes:org__db:000000000001:app/db.py:run_query", "dataset": "cvefixes",
            "label": 0, "kind": "fixed", "cwe": "CWE-89", "split": "test", "clean": True,
            "pipeline": "v12-track2-screen-board", "status": "ok",
            "function": "run_query", "path": "app/db.py", "n_lines": 14,
            "n_findings": 1, "sast_pred": 1, "semgrep_pred": 1, "bandit_pred": 0, "ast_pred": 0, "codeql_pred": 0,
            "gate_origin": "sast", "board_candidate": 1, "llm_screen_pred": 0,
            "llm_screen_p": None, "llm_screen": {"status": "skipped_sast"},
            "board_pred": 1, "board_override_pred": 1, "p_vulnerable": 0.70, "vote_share": 1.0,
            "board": {
                "valid_votes": 1, "votes": [{"verdict": "VULNERABLE", "confidence": 0.70, "p_vulnerable": 0.70}],
                "judge_pred": 1, "verdict_source": "judge_votes", "gate_origin": "sast",
                "defender_safety": 0.60, "defender_evidence": "cursor.execute(sql, (uid,))", "defender_matched_span": "cursor.execute(sql,(uid,))",
                "defender_rebuttal": "Parameterized", "evidence_grounded": True, "evidence_reason": "span_match",
                "prosecutor_status": "success", "prosecutor_raw_path": False, "prosecutor_patch_verified": True,
                "prosecutor_rebuttal": "PATCH_VERIFIED", "attacker_status": "success",
                "defender_status": "success", "judge_reasoning": "Missed param check",
            },
            "findings": [{"tool": "semgrep", "severity": "high", "line": 11, "cwe_ids": ["CWE-89"],
                          "cpg_status": "no_flow_found", "taint_paths": 0, "unfiltered_flows": 0, "sanitized_flows": 0, "rag_hits": 2}],
            "repo_context": {"status": "ok", "call_sites": 1, "cross_file_callees": 1, "callee_names": ["app/sql.py:exec_raw"], "entry_point": "decorator"},
            "stage_seconds": {"context": 0.1, "baselines": 0.0, "screen": 0.0, "cpg": 2.0, "rag": 0.2, "board": 5.5},
            "seconds": 7.8, "tokens": {"screen": {"prompt": 0, "completion": 0, "calls": 0}, "board": {"prompt": 1100, "completion": 220, "calls": 3}},
        },
        # 3. Track 1 SAST TP killed by Board + forms reversed pair with #4? Wait let's make pair p_rev reversed!
        {
            "sample_id": "s_t1_fn", "pair_id": "reposvul:org__fs:000000000002:app/files.py:read_doc", "dataset": "reposvul",
            "label": 1, "kind": "vulnerable", "cwe": "CWE-22", "split": "test", "clean": True,
            "pipeline": "v12-track2-screen-board", "status": "ok",
            "function": "read_doc", "path": "app/files.py", "n_lines": 18,
            "n_findings": 1, "sast_pred": 1, "semgrep_pred": 0, "bandit_pred": 1, "ast_pred": 0, "codeql_pred": 0,
            "gate_origin": "sast", "board_candidate": 1, "llm_screen_pred": 0,
            "llm_screen_p": None, "llm_screen": {"status": "skipped_sast"},
            "board_pred": 0, "board_override_pred": 0, "p_vulnerable": 0.25, "vote_share": 0.0,
            "board": {
                "valid_votes": 1, "votes": [{"verdict": "NOT_VULNERABLE", "confidence": 0.75, "p_vulnerable": 0.25}],
                "judge_pred": 0, "verdict_source": "judge_votes", "gate_origin": "sast",
                "defender_safety": 0.80, "defender_evidence": "os.path.join(BASE, name)", "defender_matched_span": "os.path.join(base,name)",
                "defender_rebuttal": "Uses join", "evidence_grounded": True, "evidence_reason": "span_match",
                "prosecutor_status": "success", "prosecutor_raw_path": False, "prosecutor_patch_verified": False,
                "prosecutor_rebuttal": "No bypass cited", "attacker_status": "success",
                "defender_status": "success", "judge_reasoning": "Looked safe",
            },
            "findings": [{"tool": "bandit", "severity": "medium", "line": 20, "cwe_ids": ["CWE-22"],
                          "cpg_status": "no_flow_found", "taint_paths": 0, "unfiltered_flows": 0, "sanitized_flows": 0, "rag_hits": 2}],
            "repo_context": {"status": "ok", "call_sites": 0, "cross_file_callees": 0, "callee_names": [], "entry_point": None},
            "stage_seconds": {"context": 0.05, "baselines": 0.0, "screen": 0.0, "cpg": 1.8, "rag": 0.1, "board": 5.0},
            "seconds": 7.0, "tokens": {"screen": {"prompt": 0, "completion": 0, "calls": 0}, "board": {"prompt": 950, "completion": 200, "calls": 3}},
        },
        # 4. Track 2 FP survived Board (completes reversed pair p_rev!)
        {
            "sample_id": "s_t2_fp", "pair_id": "reposvul:org__fs:000000000002:app/files.py:read_doc", "dataset": "reposvul",
            "label": 0, "kind": "fixed", "cwe": "CWE-22", "split": "test", "clean": True,
            "pipeline": "v12-track2-screen-board", "status": "ok",
            "function": "read_doc", "path": "app/files.py", "n_lines": 20,
            "n_findings": 0, "sast_pred": 0, "semgrep_pred": 0, "bandit_pred": 0, "ast_pred": 0, "codeql_pred": 0,
            "gate_origin": "llm_screen", "board_candidate": 1, "llm_screen_pred": 1, "llm_screen_threshold": 0.40,
            "llm_screen_p": 0.65,
            "llm_screen": {
                "status": "success", "verdict": "VULNERABLE", "p_vulnerable": 0.65,
                "target_line": 22, "code_span": "open(full_path)", "untrusted_input": "name",
                "suspected_cwe": "CWE-22", "risky_operation": "File open",
                "existing_guard": "realpath", "why_guard_fails": "Prefix check missing trailing slash",
                "anchor_grounded": True, "guard_capped": False, "reasoning": "File open — Prefix check missing trailing slash",
            },
            "board_pred": 1, "board_override_pred": 1, "p_vulnerable": 0.78, "vote_share": 1.0,
            "board": {
                "valid_votes": 1, "votes": [{"verdict": "VULNERABLE", "confidence": 0.78, "p_vulnerable": 0.78}],
                "judge_pred": 1, "verdict_source": "judge_votes", "gate_origin": "llm_screen",
                "defender_safety": 0.30, "defender_evidence": "none found", "defender_matched_span": "",
                "defender_rebuttal": "conceded", "evidence_grounded": False, "evidence_reason": "conceded",
                "prosecutor_status": "success", "prosecutor_raw_path": True, "prosecutor_patch_verified": False,
                "prosecutor_input_parameter": "name", "prosecutor_state_line": "open(full_path)",
                "prosecutor_rebuttal": "name reaches open(full_path)", "attacker_status": "success",
                "defender_status": "success", "judge_reasoning": "Convicted on prefix check",
            },
            "findings": [{"tool": "llm_screen", "severity": "low", "line": 22, "cwe_ids": ["CWE-22"],
                          "cpg_status": "success", "taint_paths": 1, "unfiltered_flows": 1, "sanitized_flows": 0, "rag_hits": 2}],
            "repo_context": {"status": "ok", "call_sites": 0, "cross_file_callees": 0, "callee_names": [], "entry_point": None},
            "stage_seconds": {"context": 0.05, "baselines": 0.0, "screen": 1.6, "cpg": 1.9, "rag": 0.1, "board": 5.2},
            "seconds": 8.9, "tokens": {"screen": {"prompt": 600, "completion": 140, "calls": 1}, "board": {"prompt": 1000, "completion": 210, "calls": 3}},
        },
        # 5. Track 2 TP killed by TRACK2_STRICT (`track2_uncited`) — also hits `track2_killed_tps`
        {
            "sample_id": "s_t2_uncited", "pair_id": "cvefixes:org__web:000000000003:app/views.py:delete_item", "dataset": "cvefixes",
            "label": 1, "kind": "vulnerable", "cwe": "CWE-863", "split": "test", "clean": True,
            "pipeline": "v12-track2-screen-board", "status": "ok",
            "function": "delete_item", "path": "app/views.py", "n_lines": 15,
            "n_findings": 0, "sast_pred": 0, "semgrep_pred": 0, "bandit_pred": 0, "ast_pred": 0, "codeql_pred": 0,
            "gate_origin": "llm_screen", "board_candidate": 1, "llm_screen_pred": 1, "llm_screen_threshold": 0.40,
            "llm_screen_p": 0.82,
            "llm_screen": {
                "status": "success", "verdict": "VULNERABLE", "p_vulnerable": 0.82,
                "target_line": 14, "code_span": "item.delete()", "untrusted_input": "item_id",
                "suspected_cwe": "CWE-863", "risky_operation": "Deletes item without owner check",
                "existing_guard": "none", "why_guard_fails": "No ownership check",
                "anchor_grounded": True, "guard_capped": False, "reasoning": "Deletes item without owner check",
            },
            "board_pred": 0, "board_override_pred": 1, "p_vulnerable": 0.85, "vote_share": 1.0,
            "board": {
                "valid_votes": 1, "votes": [{"verdict": "VULNERABLE", "confidence": 0.85, "p_vulnerable": 0.85}],
                "judge_pred": 1, "verdict_source": "track2_uncited", "gate_origin": "llm_screen",
                "defender_safety": 0.20, "defender_evidence": "none found", "defender_matched_span": "",
                "defender_rebuttal": "conceded", "evidence_grounded": False, "evidence_reason": "conceded",
                "prosecutor_status": "success", "prosecutor_raw_path": True, "prosecutor_patch_verified": False,
                "prosecutor_input_parameter": "", "prosecutor_state_line": "",
                "prosecutor_rebuttal": "Missing ownership check", "attacker_status": "success",
                "defender_status": "success", "judge_reasoning": "Clearly missing authz",
            },
            "findings": [{"tool": "llm_screen", "severity": "low", "line": 14, "cwe_ids": ["CWE-863"],
                          "cpg_status": "no_flow_found", "taint_paths": 0, "unfiltered_flows": 0, "sanitized_flows": 0, "rag_hits": 2}],
            "repo_context": {"status": "ok", "call_sites": 0, "cross_file_callees": 1, "callee_names": ["app/models.py:delete"], "entry_point": "decorator"},
            "stage_seconds": {"context": 0.08, "baselines": 0.0, "screen": 1.4, "cpg": 1.7, "rag": 0.1, "board": 5.1},
            "seconds": 8.4, "tokens": {"screen": {"prompt": 580, "completion": 130, "calls": 1}, "board": {"prompt": 1020, "completion": 200, "calls": 3}},
        },
        # 6. SAST-negative fixed function suppressed cleanly by Guard Check (guard_capped=True)
        {
            "sample_id": "s_t2_gc_fp", "pair_id": "cvefixes:org__web:000000000003:app/views.py:delete_item", "dataset": "cvefixes",
            "label": 0, "kind": "fixed", "cwe": "CWE-863", "split": "test", "clean": True,
            "pipeline": "v12-track2-screen-board", "status": "ok",
            "function": "delete_item", "path": "app/views.py", "n_lines": 17,
            "n_findings": 0, "sast_pred": 0, "semgrep_pred": 0, "bandit_pred": 0, "ast_pred": 0, "codeql_pred": 0,
            "gate_origin": None, "board_candidate": 0, "llm_screen_pred": 0, "llm_screen_threshold": 0.40,
            "llm_screen_p": 0.35,
            "llm_screen": {
                "status": "success", "verdict": "NOT_VULNERABLE", "p_vulnerable": 0.35,
                "target_line": 16, "code_span": "item.delete()", "untrusted_input": "item_id",
                "suspected_cwe": "CWE-863", "risky_operation": "Deletes item",
                "existing_guard": "if item.owner != user: raise PermissionError()", "why_guard_fails": "guard holds",
                "anchor_grounded": True, "guard_capped": True, "reasoning": "Deletes item",
            },
            "board_pred": 0, "board_override_pred": 0, "p_vulnerable": None, "vote_share": None,
            "findings": [],
            "repo_context": {"status": "ok", "call_sites": 0, "cross_file_callees": 1, "callee_names": ["app/models.py:delete"], "entry_point": "decorator"},
            "stage_seconds": {"context": 0.08, "baselines": 0.0, "screen": 1.3, "cpg": 0.0, "rag": 0.0, "board": 0.0},
            "seconds": 1.4, "tokens": {"screen": {"prompt": 590, "completion": 120, "calls": 1}, "board": {"prompt": 0, "completion": 0, "calls": 0}},
        },
        # 7. SAST-negative vulnerable logic bug wrongly guard-capped -> hits `track2_guard_capped_tps` AND `track2_missed_logic_tps`
        {
            "sample_id": "s_t2_gc_tp", "pair_id": "vudenc:org__auth:000000000004:app/auth.py:grant_role", "dataset": "vudenc",
            "label": 1, "kind": "vulnerable", "cwe": "CWE-863", "split": "test", "clean": True,
            "pipeline": "v12-track2-screen-board", "status": "ok",
            "function": "grant_role", "path": "app/auth.py", "n_lines": 10,
            "n_findings": 0, "sast_pred": 0, "semgrep_pred": 0, "bandit_pred": 0, "ast_pred": 0, "codeql_pred": 0,
            "gate_origin": None, "board_candidate": 0, "llm_screen_pred": 0, "llm_screen_threshold": 0.40,
            "llm_screen_p": 0.35,
            "llm_screen": {
                "status": "success", "verdict": "NOT_VULNERABLE", "p_vulnerable": 0.35,
                "target_line": 8, "code_span": "user.role = role", "untrusted_input": "role",
                "suspected_cwe": "CWE-863", "risky_operation": "Role assignment",
                "existing_guard": "is_authenticated", "why_guard_fails": "guard holds",
                "anchor_grounded": True, "guard_capped": True, "reasoning": "Role assignment",
            },
            "board_pred": 0, "board_override_pred": 0, "p_vulnerable": None, "vote_share": None,
            "findings": [],
            "repo_context": {"status": "ok", "call_sites": 0, "cross_file_callees": 0, "callee_names": [], "entry_point": None},
            "stage_seconds": {"context": 0.04, "baselines": 0.0, "screen": 1.2, "cpg": 0.0, "rag": 0.0, "board": 0.0},
            "seconds": 1.2, "tokens": {"screen": {"prompt": 500, "completion": 110, "calls": 1}, "board": {"prompt": 0, "completion": 0, "calls": 0}},
        },
        # 8. Fixed counterpart for p_t2_miss (clean TN)
        {
            "sample_id": "s_t2_tn", "pair_id": "vudenc:org__auth:000000000004:app/auth.py:grant_role", "dataset": "vudenc",
            "label": 0, "kind": "fixed", "cwe": "CWE-863", "split": "test", "clean": True,
            "pipeline": "v12-track2-screen-board", "status": "ok",
            "function": "grant_role", "path": "app/auth.py", "n_lines": 12,
            "n_findings": 0, "sast_pred": 0, "semgrep_pred": 0, "bandit_pred": 0, "ast_pred": 0, "codeql_pred": 0,
            "gate_origin": None, "board_candidate": 0, "llm_screen_pred": 0, "llm_screen_threshold": 0.40,
            "llm_screen_p": 0.12,
            "llm_screen": {
                "status": "success", "verdict": "NOT_VULNERABLE", "p_vulnerable": 0.12,
                "target_line": None, "code_span": "", "untrusted_input": "",
                "suspected_cwe": None, "risky_operation": "none",
                "existing_guard": "require_admin()", "why_guard_fails": "guard holds",
                "anchor_grounded": False, "guard_capped": False, "reasoning": "",
            },
            "board_pred": 0, "board_override_pred": 0, "p_vulnerable": None, "vote_share": None,
            "findings": [],
            "repo_context": {"status": "ok", "call_sites": 0, "cross_file_callees": 0, "callee_names": [], "entry_point": None},
            "stage_seconds": {"context": 0.04, "baselines": 0.0, "screen": 1.1, "cpg": 0.0, "rag": 0.0, "board": 0.0},
            "seconds": 1.1, "tokens": {"screen": {"prompt": 490, "completion": 100, "calls": 1}, "board": {"prompt": 0, "completion": 0, "calls": 0}},
        },
    ]


class TestRunnerTelemetry:
    def test_board_summary_persists_rebuttal_defender_and_raw_judge_pred(self):
        from hackersec.evaluation.realworld.runner import _board_summary, _live_metrics

        res = {
            "valid_votes": 1,
            "votes": [{"status": "success", "verdict": "VULNERABLE", "confidence": 0.88, "p_vulnerable": 0.88, "reasoning": "Missing check"}],
            "verdict_source": "track2_uncited",
            "gate_origin": "llm_screen",
            "board_track": "llm_screen",
            "attacker": {
                "status": "success", "exploitability_confidence": 0.82, "finding_ids": ["F1"],
                "vulnerability": "Missing authz", "target_line": 14, "untrusted_input": "doc_id",
            },
            "defender": {
                "status": "success", "safety_confidence": 0.25,
                "sanitization_evidence": "none found", "rebuttal": "No check found",
            },
            "prosecutor_rebuttal": {
                "status": "success", "raw_path": True, "patch_verified": False,
                "input_parameter": "doc_id", "state_line": "doc.delete()", "rebuttal": "Unguarded delete",
            },
            "evidence_check": {"grounded": False, "reason": "conceded", "matched_span": ""},
        }
        summary = _board_summary(res)
        assert summary["judge_pred"] == 1
        assert summary["prosecutor_status"] == "success"
        assert summary["prosecutor_raw_path"] is True
        assert summary["prosecutor_patch_verified"] is False
        assert summary["prosecutor_input_parameter"] == "doc_id"
        assert summary["prosecutor_state_line"] == "doc.delete()"
        assert summary["defender_evidence"] == "none found"
        assert summary["attacker_target_line"] == 14
        assert summary["attacker_untrusted_input"] == "doc_id"

        recs = {r["sample_id"]: r for r in _v12_records()}
        live = _live_metrics(recs)
        assert live["ok"] == 8
        assert live["sast_flagged"] == 3
        assert live["screened"] == 5
        assert live["screen_escalated"] == 2
        assert live["anchor_grounded"] == 2
        assert live["guard_capped"] == 2
        assert live["t2_uncited_drops"] == 1
        assert live["cpg_t2_flows"] == 1
        assert live["avg_stage_seconds"]["screen"] > 0


class TestDiagnosticsAndReportIntegration:
    def test_diagnostics_covers_all_buckets_and_renders_markdown(self):
        from hackersec.evaluation.realworld import diagnostics

        rows = _v12_records()
        diag = diagnostics.build_diagnostics(rows, "test")

        # Funnel checks
        funnel = diag["funnel"]
        assert funnel["total"] == {"n": 8, "vulnerable": 4, "fixed": 4}
        assert funnel["track1_sast"]["gate_entering"]["tp"] == 2
        assert funnel["track1_sast"]["gate_entering"]["fp"] == 1
        assert funnel["track2_sast_negative"]["pool"]["n"] == 5
        assert funnel["track2_sast_negative"]["escalated"]["n"] == 2
        assert funnel["track2_sast_negative"]["board_raw_judge"]["tp"] == 1
        assert funnel["track2_sast_negative"]["board_final"]["tp"] == 0

        # Track 2 diagnostics
        t2 = diag["track2"]
        assert len(t2["threshold_sweep"]) == 8
        assert t2["guard_check_impact"]["capped_total"] == 2
        assert t2["guard_check_impact"]["capped_fixed"] == 1
        assert t2["guard_check_impact"]["capped_vulnerable"] == 1
        assert "track2_uncited" in t2["verdict_sources"]["llm_screen"]
        assert t2["prosecutor_rebuttal"]["llm_screen"]["raw_path_total"] == 2
        assert t2["anchor_and_cpg_impact"]["anchor_grounded"]["true"]["n"] == 2
        assert t2["callee_context_impact"]["with_cross_file_callees"]["n"] == 3

        # All 8 error buckets populated as expected
        counts = diag["error_case_counts"]
        assert counts["track2_killed_tps"] == 1
        assert counts["track2_survived_fps"] == 1
        assert counts["track2_guard_capped_tps"] == 1
        assert counts["track2_uncited_killed_tps"] == 1
        assert counts["track2_missed_logic_tps"] == 1
        assert counts["track1_board_killed_tps"] == 1
        assert counts["track1_board_survived_fps"] == 1
        assert counts["reversed_pairs"] == 1

        # Timing + markdown rendering
        assert diag["timing"] is not None and "screen" in diag["timing"]
        md = "\n".join(diagnostics.render_diagnostics_markdown(diag))
        assert "Pipeline Funnel" in md
        assert "Threshold Sweep" in md
        assert "diagnostics_latest.json" in md

    def test_diagnostics_backward_compatible_with_legacy_v11_rows(self):
        from hackersec.evaluation.realworld import diagnostics

        legacy = [
            {
                "sample_id": "leg1", "pair_id": "p1", "dataset": "cvefixes",
                "label": 1, "kind": "vulnerable", "cwe": "CWE-89", "split": "test",
                "n_findings": 1, "sast_pred": 1, "gate_origin": "sast",
                "board_pred": 1, "p_vulnerable": 0.8, "llm_context_p": 0.7,
                "board": {"votes": [{"verdict": "VULNERABLE"}], "verdict_source": "judge_votes"},
                "findings": [{"tool": "semgrep", "taint_paths": 1}],
            },
            {
                "sample_id": "leg2", "pair_id": "p1", "dataset": "cvefixes",
                "label": 0, "kind": "fixed", "cwe": "CWE-89", "split": "test",
                "n_findings": 0, "sast_pred": 0, "gate_origin": None,
                "board_pred": 0, "p_vulnerable": None, "llm_context_p": 0.2,
                "findings": [],
            },
        ]
        diag = diagnostics.build_diagnostics(legacy, "test")
        assert diag["timing"] is None
        assert diag["funnel"]["total"]["n"] == 2
        assert len(diagnostics.render_diagnostics_markdown(diag)) > 0

    def test_report_writes_diagnostics_json_and_cli_status_and_inspect_work(self, tmp_path, monkeypatch, capsys):
        from hackersec.evaluation.realworld import __main__ as cli
        from hackersec.evaluation.realworld import report, split, state

        results_dir = tmp_path / "results"
        root_dir = tmp_path / "workspace"
        results_dir.mkdir(parents=True)
        root_dir.mkdir(parents=True)

        recs = _v12_records()
        samples = [
            {
                "sample_id": r["sample_id"], "pair_id": r["pair_id"], "dataset": r["dataset"],
                "label": r["label"], "kind": r["kind"], "cwe": r["cwe"],
                "function": r["function"], "path": r["path"], "line_start": 1, "line_end": r["n_lines"],
            }
            for r in recs
        ]
        pairs = {r["pair_id"]: {"split": "test", "clean": True} for r in recs}

        (root_dir / "samples.jsonl").write_text("\n".join(json.dumps(s) for s in samples) + "\n", encoding="utf-8")
        (root_dir / "splits.json").write_text(json.dumps({"seed": split.SEED, "dev_fraction": split.DEV_FRACTION, "pairs": pairs}), encoding="utf-8")
        (results_dir / "results.jsonl").write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")

        monkeypatch.setattr(state, "ROOT", root_dir)
        monkeypatch.setattr(state, "RESULTS_DIR", results_dir)
        monkeypatch.setattr(state, "SAMPLES_PATH", root_dir / "samples.jsonl")
        monkeypatch.setattr(state, "RESULTS_PATH", results_dir / "results.jsonl")
        monkeypatch.setattr(state, "STATUS_PATH", results_dir / "status.json")
        monkeypatch.setattr(state, "BUILD_PROGRESS_PATH", root_dir / "build_progress.json")
        monkeypatch.setattr(split, "SPLITS_PATH", root_dir / "splits.json")
        monkeypatch.setattr(report, "BOOTSTRAP", 0)

        rep = report.build_report(write=True)
        diag_path = results_dir / "diagnostics_latest.json"
        assert diag_path.exists()
        assert "diagnostics" in rep
        # Lean report_latest.json omits raw error_cases list; diagnostics_latest.json holds full cases.
        assert "error_cases" not in rep["diagnostics"]["test"]
        diag_disk = json.loads(diag_path.read_text(encoding="utf-8"))
        assert len(diag_disk["test"]["error_cases"]["track2_killed_tps"]) == 1
        assert "## Pipeline Diagnostics (Track 1 vs Track 2)" in rep["markdown"]

        # CLI status --detailed
        assert cli._status(detailed=True) == 0
        out = capsys.readouterr().out
        assert "Track 1 (SAST):" in out
        assert "Track 2 (Soft LLM Screen):" in out
        assert "verdict_source" in out

        # CLI inspect summary + bucket + reversed_pairs + CWE JSON
        assert cli._inspect() == 0
        assert "track2_killed_tps" in capsys.readouterr().out

        assert cli._inspect(bucket="track2_killed_tps", limit=5) == 0
        out_killed = capsys.readouterr().out
        assert "s_t2_uncited" in out_killed and "track2_uncited" in out_killed

        assert cli._inspect(bucket="reversed_pairs", limit=5) == 0
        assert "REVERSED PAIR" in capsys.readouterr().out

        assert cli._inspect(cwe="CWE-863", as_json=True) == 0
        cwe_payload = json.loads(capsys.readouterr().out)
        assert cwe_payload["cwe"] == "CWE-863" and cwe_payload["total"] == 4


class TestColabAndDockerReadiness:
    def test_colab_notebook_is_valid_nbformat_and_parses_all_code_cells(self):
        nb_path = Path("colab_eval.ipynb")
        assert nb_path.exists()
        nb = json.loads(nb_path.read_text(encoding="utf-8"))
        assert nb["nbformat"] == 4
        code_cells = [c for c in nb["cells"] if c["cell_type"] == "code"]
        assert len(code_cells) >= 8
        for cell in code_cells:
            src = "".join(cell["source"])
            # Strip IPython `!` shell bang lines before Python AST validation
            py_only = "\n".join(line for line in src.splitlines() if not line.lstrip().startswith("!"))
            ast.parse(py_only)

    def test_docker_compose_defaults_to_v12_threshold_rule(self):
        dc = Path("docker-compose.yml").read_text(encoding="utf-8")
        assert "REALWORLD_LLM_SCREEN_RULE=${REALWORLD_LLM_SCREEN_RULE:-threshold}" in dc
        assert "REALWORLD_LLM_SCREEN_THRESHOLD=${REALWORLD_LLM_SCREEN_THRESHOLD:-0.40}" in dc
