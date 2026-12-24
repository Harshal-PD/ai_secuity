"""
Deep pipeline diagnostics for the real-world evaluation.

Computes Track 1 (SAST-gated) vs Track 2 (Soft LLM Screen) waterfalls,
screen threshold sweeps, guard-check impact, verdict-source and prosecutor
rebuttal breakdowns, anchor/Joern/callee stratifications, stage latencies,
and highest-confidence failure cases for `diagnostics_latest.json`.

All functions are pure and 100% backward-compatible with older checkpoints
that lack `llm_screen`, `prosecutor_raw_path`, `judge_pred`, or `stage_seconds`.
"""

from collections import defaultdict

import numpy as np

from hackersec.evaluation.realworld import families, fusion

SCREEN_THRESHOLDS = (0.30, 0.35, 0.40, 0.45, 0.50, 0.60, 0.70, 0.80)
CANONICAL_STAGES = ("context", "baselines", "screen", "cpg", "rag", "board")
TOP_TRACK2_CWES = 15

ERROR_BUCKET_DESCRIPTIONS = {
    "track2_killed_tps": "Track 2 escalated TPs dismissed by the Board (`board_pred == 0`)",
    "track2_survived_fps": "Track 2 escalated FPs convicted by the Board (`board_pred == 1`)",
    "track2_guard_capped_tps": "SAST-negative TPs suppressed by the Screen guard-check score cap",
    "track2_uncited_killed_tps": "Track 2 TPs flipped to SAFE by `TRACK2_STRICT` (`track2_uncited`)",
    "track2_missed_logic_tps": "SAST-negative logic/semantic TPs never escalated by the Screen",
    "track1_board_killed_tps": "Track 1 (SAST) TPs dismissed by the Board (`board_pred == 0`)",
    "track1_board_survived_fps": "Track 1 (SAST) FPs convicted by the Board (`board_pred == 1`)",
    "reversed_pairs": "Pairs where the fixed version was convicted and the vulnerable version cleared",
}


# ── Defensive record accessors (v1–v12 compatible) ──────────────────────────

def _opt_float(value) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _opt_int(value) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _safe_rate(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def _safe_ratio(num: int, den: int) -> float:
    return round(num / den, 4) if den else 0.0


def _is_flagged(r: dict) -> bool:
    if "flagged" in r:
        return bool(r["flagged"])
    return (r.get("n_findings") or 0) > 0


def _gate_origin(r: dict) -> str | None:
    if "gate_origin" in r:
        return r.get("gate_origin")
    return "sast" if _is_flagged(r) else None


def _board_ran(r: dict) -> bool:
    if "board_ran" in r:
        return bool(r["board_ran"])
    return _gate_origin(r) in ("sast", "llm_screen")


def _board(r: dict) -> dict:
    b = r.get("board")
    return b if isinstance(b, dict) else {}


def _screen(r: dict) -> dict:
    s = r.get("llm_screen")
    return s if isinstance(s, dict) else {}


def _repo_ctx(r: dict) -> dict:
    rc = r.get("repo_context")
    return rc if isinstance(rc, dict) else {}


def _is_screened(r: dict) -> bool:
    """True when a SAST-negative function was scored by the Track 2 Screen
    (or by `llm_context` in legacy v11 rows lacking `llm_screen`)."""
    scr = r.get("llm_screen")
    if isinstance(scr, dict):
        st = scr.get("status")
        if st is not None:
            return st in ("success", "failed_parsing")
        return "p_vulnerable" in scr or "guard_capped" in scr
    return r.get("llm_screen_p") is not None or r.get("llm_context_p") is not None


def _has_screen_dict(r: dict) -> bool:
    """True when the dedicated v12 `llm_screen` dict ran on this function."""
    scr = r.get("llm_screen")
    if not isinstance(scr, dict) or not scr:
        return False
    st = scr.get("status")
    return st in ("success", "failed_parsing") or (
        st is None and ("guard_capped" in scr or "p_vulnerable" in scr)
    )


def _screen_score(r: dict) -> float | None:
    """Track 2 screen probability on a SAST-negative row, falling back to
    `llm_context_p` on legacy v11 records."""
    p = _opt_float(r.get("llm_screen_p"))
    if p is None:
        scr = _screen(r)
        if scr.get("status") not in ("skipped_sast", "disabled"):
            p = _opt_float(scr.get("p_vulnerable"))
    if p is None:
        p = _opt_float(r.get("llm_context_p"))
    return p


def _raw_judge_pred(r: dict) -> int | None:
    """Raw Judge vote before `TRACK2_STRICT`, `CODEQL_AUTOCONVICT`, or evidence override.

    Uses `board["judge_pred"]` (or top-level `judge_pred`) when present, else
    reconstructs from `board["votes"]` or `verdict_source`, and finally falls
    back to `board_pred`.
    """
    b = _board(r)
    jp = _opt_int(b.get("judge_pred"))
    if jp is not None:
        return jp
    jp = _opt_int(r.get("judge_pred"))
    if jp is not None:
        return jp
    valid = [v for v in (b.get("votes") or []) if isinstance(v, dict) and v.get("verdict")]
    if valid:
        share = sum(1 for v in valid if v.get("verdict") == "VULNERABLE") / len(valid)
        return int(share >= 0.5)
    vs = b.get("verdict_source")
    if vs == "track2_uncited":
        return 1
    if vs in ("codeql_agrees", "evidence_rule"):
        return 0
    return _opt_int(r.get("board_pred"))


def _has_taint_flow(r: dict) -> bool:
    return any(
        (f.get("taint_paths") or 0) > 0
        for f in (r.get("findings") or [])
        if isinstance(f, dict)
    )


def _prosecutor_fields(board: dict) -> dict | None:
    """Extract prosecutor rebuttal telemetry from flattened v12 `board` fields
    or a nested `prosecutor_rebuttal` dict; None on legacy v11 records."""
    nested = board.get("prosecutor_rebuttal") if isinstance(board.get("prosecutor_rebuttal"), dict) else None
    has_flat = any(
        k in board and board.get(k) is not None
        for k in ("prosecutor_raw_path", "prosecutor_patch_verified", "prosecutor_status")
    )
    if not has_flat and nested is None:
        return None
    status = board.get("prosecutor_status")
    if status is None and nested is not None:
        status = nested.get("status")
    raw_path = board.get("prosecutor_raw_path")
    if raw_path is None and nested is not None:
        raw_path = nested.get("raw_path")
    patch_verified = board.get("prosecutor_patch_verified")
    if patch_verified is None and nested is not None:
        patch_verified = nested.get("patch_verified")
    return {
        "status": status,
        "raw_path": bool(raw_path),
        "patch_verified": bool(patch_verified),
    }


def _e2e_metrics(rows: list[dict], pred_fn) -> dict:
    tp = sum(1 for r in rows if pred_fn(r) == 1 and r.get("label") == 1)
    fp = sum(1 for r in rows if pred_fn(r) == 1 and r.get("label") == 0)
    tn = sum(1 for r in rows if pred_fn(r) == 0 and r.get("label") == 0)
    fn = sum(1 for r in rows if pred_fn(r) == 0 and r.get("label") == 1)
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "n": len(rows),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "fpr": round(fpr, 4),
        "f1": round(fusion.metric(tp, fp, fn, tn, "f1"), 4),
        "balanced_accuracy": round(fusion.metric(tp, fp, fn, tn, "balanced_accuracy"), 4),
        "mcc": round(fusion.metric(tp, fp, fn, tn, "mcc"), 4),
        "youden": round(rec - fpr, 4),
    }


def _pool_filter_metrics(pool: list[dict], pred_fn) -> dict:
    tp = sum(1 for r in pool if pred_fn(r) == 1 and r.get("label") == 1)
    fp = sum(1 for r in pool if pred_fn(r) == 1 and r.get("label") == 0)
    tn = sum(1 for r in pool if pred_fn(r) == 0 and r.get("label") == 0)
    fn = sum(1 for r in pool if pred_fn(r) == 0 and r.get("label") == 1)
    pos = tp + fn
    return {
        "n": tp + fp,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": _safe_ratio(tp, tp + fp),
        "recall_of_pool": _safe_ratio(tp, pos),
        "f1": round(fusion.metric(tp, fp, fn, tn, "f1"), 4),
        "balanced_accuracy": round(fusion.metric(tp, fp, fn, tn, "balanced_accuracy"), 4),
        "mcc": round(fusion.metric(tp, fp, fn, tn, "mcc"), 4),
    }


# ── 1. End-to-end waterfall ──────────────────────────────────────────────────

def pipeline_funnel(rows: list[dict]) -> dict:
    """Exact Track 1 vs Track 2 vs Combined end-to-end waterfall over `rows`."""
    total_n = len(rows)
    total_vuln = sum(1 for r in rows if r.get("label") == 1)
    total_fixed = total_n - total_vuln
    has_fusion = any(r.get("fusion_pred") is not None for r in rows)

    # Track 1: SAST-gated functions
    t1 = [r for r in rows if _is_flagged(r)]
    t1_tp = sum(1 for r in t1 if r.get("label") == 1)
    t1_fp = len(t1) - t1_tp
    t1_rj_tp = sum(1 for r in t1 if _raw_judge_pred(r) == 1 and r.get("label") == 1)
    t1_rj_fp = sum(1 for r in t1 if _raw_judge_pred(r) == 1 and r.get("label") == 0)
    t1_board = _pool_filter_metrics(t1, lambda r: int(r.get("board_pred") or 0))
    t1_fusion = (
        _pool_filter_metrics(t1, lambda r: int(r.get("fusion_pred") or 0))
        if has_fusion
        else None
    )

    # Track 2: SAST-negative pool -> Screen -> Escalated -> Board -> Fusion
    sast_neg = [r for r in rows if not _is_flagged(r)]
    pool_n = len(sast_neg)
    pool_vuln = sum(1 for r in sast_neg if r.get("label") == 1)
    pool_fixed = pool_n - pool_vuln

    screened = [r for r in sast_neg if _is_screened(r)]
    scr_vuln = sum(1 for r in screened if r.get("label") == 1)

    t2 = [r for r in sast_neg if _gate_origin(r) == "llm_screen"]
    esc_n = len(t2)
    esc_tp = sum(1 for r in t2 if r.get("label") == 1)
    esc_fp = esc_n - esc_tp

    t2_rj_tp = sum(1 for r in t2 if _raw_judge_pred(r) == 1 and r.get("label") == 1)
    t2_rj_fp = sum(1 for r in t2 if _raw_judge_pred(r) == 1 and r.get("label") == 0)

    t2_bf_tp = sum(1 for r in t2 if r.get("board_pred") == 1 and r.get("label") == 1)
    t2_bf_fp = sum(1 for r in t2 if r.get("board_pred") == 1 and r.get("label") == 0)

    t2_fusion = None
    if has_fusion:
        t2_f_tp = sum(1 for r in t2 if int(r.get("fusion_pred") or 0) == 1 and r.get("label") == 1)
        t2_f_fp = sum(1 for r in t2 if int(r.get("fusion_pred") or 0) == 1 and r.get("label") == 0)
        t2_fusion = {
            "n": t2_f_tp + t2_f_fp,
            "tp": t2_f_tp,
            "fp": t2_f_fp,
            "precision": _safe_ratio(t2_f_tp, t2_f_tp + t2_f_fp),
            "keep_rate_tp": _safe_rate(t2_f_tp, esc_tp),
            "keep_rate_fp": _safe_rate(t2_f_fp, esc_fp),
        }

    return {
        "total": {"n": total_n, "vulnerable": total_vuln, "fixed": total_fixed},
        "track1_sast": {
            "gate_entering": {
                "n": len(t1),
                "tp": t1_tp,
                "fp": t1_fp,
                "precision": _safe_ratio(t1_tp, len(t1)),
            },
            "board_raw_judge": {
                "n": t1_rj_tp + t1_rj_fp,
                "tp": t1_rj_tp,
                "fp": t1_rj_fp,
                "precision": _safe_ratio(t1_rj_tp, t1_rj_tp + t1_rj_fp),
            },
            "board_final": t1_board,
            "fusion": t1_fusion,
        },
        "track2_sast_negative": {
            "pool": {"n": pool_n, "vulnerable": pool_vuln, "fixed": pool_fixed},
            "screened": {"n": len(screened), "vulnerable": scr_vuln, "fixed": len(screened) - scr_vuln},
            "escalated": {
                "n": esc_n,
                "tp": esc_tp,
                "fp": esc_fp,
                "precision": _safe_ratio(esc_tp, esc_n),
                "recall_of_missed": _safe_ratio(esc_tp, pool_vuln),
                "fpr": _safe_ratio(esc_fp, pool_fixed),
            },
            "board_raw_judge": {
                "n": t2_rj_tp + t2_rj_fp,
                "tp": t2_rj_tp,
                "fp": t2_rj_fp,
                "precision": _safe_ratio(t2_rj_tp, t2_rj_tp + t2_rj_fp),
            },
            "board_final": {
                "n": t2_bf_tp + t2_bf_fp,
                "tp": t2_bf_tp,
                "fp": t2_bf_fp,
                "precision": _safe_ratio(t2_bf_tp, t2_bf_tp + t2_bf_fp),
                "keep_rate_tp": _safe_rate(t2_bf_tp, esc_tp),
                "keep_rate_fp": _safe_rate(t2_bf_fp, esc_fp),
            },
            "fusion": t2_fusion,
        },
        "combined_e2e": {
            "board": _e2e_metrics(rows, lambda r: int(r.get("board_pred") or 0)),
            "fusion": (
                _e2e_metrics(rows, lambda r: int(r.get("fusion_pred") or 0))
                if has_fusion
                else None
            ),
        },
    }


# ── 2. Track 2 & Board deep diagnostics ──────────────────────────────────────

def _t2_stratum(bucket: list[dict], include_taint_rate: bool = False) -> dict:
    n = len(bucket)
    tp = sum(1 for r in bucket if r.get("label") == 1)
    fp = n - tp
    btp = sum(1 for r in bucket if r.get("board_pred") == 1 and r.get("label") == 1)
    bfp = sum(1 for r in bucket if r.get("board_pred") == 1 and r.get("label") == 0)
    out = {
        "n": n,
        "tp": tp,
        "fp": fp,
        "board_tp": btp,
        "board_fp": bfp,
        "board_precision": _safe_rate(btp, btp + bfp),
    }
    if include_taint_rate:
        out["cpg_taint_rate"] = _safe_rate(sum(1 for r in bucket if _has_taint_flow(r)), n)
    return out


def _callee_stratum(bucket: list[dict]) -> dict:
    btp = sum(1 for r in bucket if r.get("board_pred") == 1 and r.get("label") == 1)
    bfp = sum(1 for r in bucket if r.get("board_pred") == 1 and r.get("label") == 0)
    btn = sum(1 for r in bucket if r.get("board_pred") == 0 and r.get("label") == 0)
    bfn = sum(1 for r in bucket if r.get("board_pred") == 0 and r.get("label") == 1)
    return {
        "n": len(bucket),
        "board_tp": btp,
        "board_fp": bfp,
        "board_tn": btn,
        "board_fn": bfn,
        "precision": _safe_rate(btp, btp + bfp),
        "mcc": round(fusion.metric(btp, bfp, bfn, btn, "mcc"), 4),
        "balanced_accuracy": round(fusion.metric(btp, bfp, bfn, btn, "balanced_accuracy"), 4),
    }


def track2_diagnostics(rows: list[dict]) -> dict:
    """Deep breakdown of Track 2 screening, guard checks, verdict sources,
    prosecutor rebuttals, anchor/CPG/callee impact, and missed CWEs."""
    sast_neg = [r for r in rows if not _is_flagged(r)]
    pool_vuln = sum(1 for r in sast_neg if r.get("label") == 1)
    pool_fixed = len(sast_neg) - pool_vuln

    # 2a. Threshold sweep on SAST-negative pool
    scored_neg = [(r, _screen_score(r)) for r in sast_neg]
    threshold_sweep = []
    for t in SCREEN_THRESHOLDS:
        tp = sum(1 for r, s in scored_neg if s is not None and s >= t and r.get("label") == 1)
        fp = sum(1 for r, s in scored_neg if s is not None and s >= t and r.get("label") == 0)
        fn = pool_vuln - tp
        tn = pool_fixed - fp
        n_flagged = tp + fp
        threshold_sweep.append({
            "threshold": t,
            "n_flagged": n_flagged,
            "tp": tp,
            "fp": fp,
            "precision": _safe_ratio(tp, n_flagged),
            "recall_of_missed": _safe_ratio(tp, pool_vuln),
            "fpr": _safe_ratio(fp, pool_fixed),
            "mcc": round(fusion.metric(tp, fp, fn, tn, "mcc"), 4),
        })

    # 2b. Guard-check cap impact over screened SAST-negative rows with llm_screen dict
    screened_v12 = [r for r in sast_neg if _has_screen_dict(r)]
    capped = [r for r in screened_v12 if bool(_screen(r).get("guard_capped"))]
    uncapped = [r for r in screened_v12 if not bool(_screen(r).get("guard_capped"))]
    capped_total = len(capped)
    capped_vuln = sum(1 for r in capped if r.get("label") == 1)
    capped_fixed = capped_total - capped_vuln
    uncapped_vuln = sum(1 for r in uncapped if r.get("label") == 1)
    uncapped_fixed = len(uncapped) - uncapped_vuln
    guard_check_impact = {
        "n_screened": len(screened_v12),
        "capped_total": capped_total,
        "capped_vulnerable": capped_vuln,
        "capped_fixed": capped_fixed,
        "uncapped_vulnerable": uncapped_vuln,
        "uncapped_fixed": uncapped_fixed,
        "fp_suppression_precision": _safe_rate(capped_fixed, capped_total),
    }

    # 2c. Verdict sources grouped by track
    verdict_sources: dict[str, dict[str, dict]] = {"sast": {}, "llm_screen": {}}
    raw_vs: dict[str, dict[str, list[dict]]] = {"sast": defaultdict(list), "llm_screen": defaultdict(list)}
    for r in rows:
        origin = _gate_origin(r)
        if not _board_ran(r) or origin not in raw_vs:
            continue
        src = _board(r).get("verdict_source") or "unknown"
        raw_vs[origin][src].append(r)
    for track in ("sast", "llm_screen"):
        for src, rs in sorted(raw_vs[track].items(), key=lambda kv: (-len(kv[1]), kv[0])):
            vuln = sum(1 for r in rs if r.get("label") == 1)
            verdict_sources[track][src] = {
                "n": len(rs),
                "vulnerable": vuln,
                "fixed": len(rs) - vuln,
                "predicted_vuln": sum(1 for r in rs if r.get("board_pred") == 1),
            }

    # 2d. Prosecutor rebuttal breakdown grouped by track
    prosecutor_rebuttal: dict[str, dict] = {}
    for track in ("sast", "llm_screen"):
        track_rows = [r for r in rows if _board_ran(r) and _gate_origin(r) == track]
        rec = [(r, pf) for r in track_rows if (pf := _prosecutor_fields(_board(r))) is not None]
        vuln_rec = [(r, pf) for r, pf in rec if r.get("label") == 1]
        fixed_rec = [(r, pf) for r, pf in rec if r.get("label") == 0]
        rp_v = sum(1 for _, pf in vuln_rec if pf["raw_path"])
        rp_f = sum(1 for _, pf in fixed_rec if pf["raw_path"])
        pv_v = sum(1 for _, pf in vuln_rec if pf["patch_verified"])
        pv_f = sum(1 for _, pf in fixed_rec if pf["patch_verified"])
        pf_fail = sum(1 for _, pf in rec if pf["status"] is not None and pf["status"] != "success")
        prosecutor_rebuttal[track] = {
            "n": len(rec),
            "vulnerable": len(vuln_rec),
            "fixed": len(fixed_rec),
            "raw_path_total": rp_v + rp_f,
            "raw_path_rate": _safe_rate(rp_v + rp_f, len(rec)),
            "raw_path_vulnerable": rp_v,
            "raw_path_vulnerable_rate": _safe_rate(rp_v, len(vuln_rec)),
            "raw_path_fixed": rp_f,
            "raw_path_fixed_rate": _safe_rate(rp_f, len(fixed_rec)),
            "patch_verified_total": pv_v + pv_f,
            "patch_verified_rate": _safe_rate(pv_v + pv_f, len(rec)),
            "patch_verified_vulnerable": pv_v,
            "patch_verified_vulnerable_rate": _safe_rate(pv_v, len(vuln_rec)),
            "patch_verified_fixed": pv_f,
            "patch_verified_fixed_rate": _safe_rate(pv_f, len(fixed_rec)),
            "parse_failed": pf_fail,
            "parse_failed_rate": _safe_rate(pf_fail, len(rec)),
        }

    # 2e. Anchor grounding & Joern taint impact on Track 2 escalated rows
    t2 = [r for r in sast_neg if _gate_origin(r) == "llm_screen"]
    grounded = [r for r in t2 if bool(_screen(r).get("anchor_grounded"))]
    ungrounded = [r for r in t2 if not bool(_screen(r).get("anchor_grounded"))]
    with_taint = [r for r in t2 if _has_taint_flow(r)]
    without_taint = [r for r in t2 if not _has_taint_flow(r)]
    anchor_and_cpg_impact = {
        "anchor_grounded": {
            "true": _t2_stratum(grounded, include_taint_rate=True),
            "false": _t2_stratum(ungrounded, include_taint_rate=True),
        },
        "has_taint_flow": {
            "true": _t2_stratum(with_taint, include_taint_rate=False),
            "false": _t2_stratum(without_taint, include_taint_rate=False),
        },
    }

    # 2f. Cross-file callee context impact across all board_ran rows
    board_rows = [r for r in rows if _board_ran(r)]
    with_callees = [r for r in board_rows if (_repo_ctx(r).get("cross_file_callees") or 0) > 0]
    without_callees = [r for r in board_rows if not ((_repo_ctx(r).get("cross_file_callees") or 0) > 0)]
    callee_context_impact = {
        "with_cross_file_callees": _callee_stratum(with_callees),
        "without_cross_file_callees": _callee_stratum(without_callees),
    }

    # 2g. Top 15 CWEs in the SAST-negative pool
    by_cwe: dict[str, list[dict]] = defaultdict(list)
    for r in sast_neg:
        by_cwe[r.get("cwe") or "unknown"].append(r)
    ranked_cwes = sorted(
        by_cwe.items(),
        key=lambda kv: (-len(kv[1]), -sum(1 for r in kv[1] if r.get("label") == 1), kv[0]),
    )[:TOP_TRACK2_CWES]
    cwe_track2_breakdown = {}
    for cwe, rs in ranked_cwes:
        cwe_track2_breakdown[cwe] = {
            "family": families.family(cwe),
            "family_group": families.group(cwe),
            "n": len(rs),
            "vulnerable": sum(1 for r in rs if r.get("label") == 1),
            "screen_tp": sum(1 for r in rs if _gate_origin(r) == "llm_screen" and r.get("label") == 1),
            "screen_fp": sum(1 for r in rs if _gate_origin(r) == "llm_screen" and r.get("label") == 0),
            "board_tp": sum(
                1 for r in rs if _gate_origin(r) == "llm_screen" and r.get("board_pred") == 1 and r.get("label") == 1
            ),
            "board_fp": sum(
                1 for r in rs if _gate_origin(r) == "llm_screen" and r.get("board_pred") == 1 and r.get("label") == 0
            ),
        }

    return {
        "threshold_sweep": threshold_sweep,
        "guard_check_impact": guard_check_impact,
        "verdict_sources": verdict_sources,
        "prosecutor_rebuttal": prosecutor_rebuttal,
        "anchor_and_cpg_impact": anchor_and_cpg_impact,
        "callee_context_impact": callee_context_impact,
        "cwe_track2_breakdown": cwe_track2_breakdown,
    }


# ── 3. Stage latency summary ─────────────────────────────────────────────────

def stage_timing_summary(rows: list[dict]) -> dict | None:
    """Per-stage latency statistics across rows with `stage_seconds`, else None."""
    timed = [r for r in rows if isinstance(r.get("stage_seconds"), dict)]
    if not timed:
        return None
    extra = sorted(
        {k for r in timed for k in r["stage_seconds"].keys()} - set(CANONICAL_STAGES) - {"total"}
    )
    stages = list(CANONICAL_STAGES) + extra + ["total"]
    out: dict[str, dict] = {}
    for stage in stages:
        vals: list[float] = []
        for r in timed:
            ss = r["stage_seconds"]
            raw = ss.get("total") if stage == "total" and "total" in ss else (
                r.get("seconds") if stage == "total" else ss.get(stage)
            )
            v = _opt_float(raw)
            vals.append(v if v is not None and v >= 0.0 else 0.0)
        nonzero = [v for v in vals if v > 0.0]
        out[stage] = {
            "n_nonzero": len(nonzero),
            "mean_all": round(float(np.mean(vals)), 2) if vals else 0.0,
            "mean_nonzero": round(float(np.mean(nonzero)), 2) if nonzero else 0.0,
            "p50_nonzero": round(float(np.percentile(nonzero, 50)), 2) if nonzero else 0.0,
            "p95_nonzero": round(float(np.percentile(nonzero, 95)), 2) if nonzero else 0.0,
            "total_hours": round(sum(vals) / 3600.0, 3),
        }
    return out


# ── 4. Failure-case extraction ───────────────────────────────────────────────

def _compact_case(r: dict) -> dict:
    """Concise, self-contained diagnostic summary of one evaluated sample."""
    scr = _screen(r)
    screen_ran = bool(scr) and scr.get("status") not in ("skipped_sast", "disabled")
    screen_out = (
        {
            "target_line": scr.get("target_line"),
            "code_span": scr.get("code_span"),
            "untrusted_input": scr.get("untrusted_input"),
            "suspected_cwe": scr.get("suspected_cwe"),
            "existing_guard": scr.get("existing_guard"),
            "why_guard_fails": scr.get("why_guard_fails"),
            "anchor_grounded": scr.get("anchor_grounded"),
            "guard_capped": scr.get("guard_capped"),
        }
        if screen_ran
        else None
    )

    b = _board(r)
    nested_reb = b.get("prosecutor_rebuttal") if isinstance(b.get("prosecutor_rebuttal"), dict) else {}
    reb_text = (
        b.get("prosecutor_rebuttal")
        if isinstance(b.get("prosecutor_rebuttal"), str)
        else nested_reb.get("rebuttal")
    )
    defender_evidence = (
        b.get("defender_evidence")
        if b.get("defender_evidence") is not None
        else b.get("sanitization_evidence")
    )
    board_out = (
        {
            "defender_safety": b.get("defender_safety"),
            "defender_evidence": defender_evidence,
            "evidence_grounded": b.get("evidence_grounded"),
            "evidence_reason": b.get("evidence_reason"),
            "prosecutor_raw_path": (
                b.get("prosecutor_raw_path")
                if "prosecutor_raw_path" in b
                else nested_reb.get("raw_path")
            ),
            "prosecutor_patch_verified": (
                b.get("prosecutor_patch_verified")
                if "prosecutor_patch_verified" in b
                else nested_reb.get("patch_verified")
            ),
            "prosecutor_input_parameter": (
                b.get("prosecutor_input_parameter")
                if "prosecutor_input_parameter" in b
                else nested_reb.get("input_parameter")
            ),
            "prosecutor_state_line": (
                b.get("prosecutor_state_line")
                if "prosecutor_state_line" in b
                else nested_reb.get("state_line")
            ),
            "prosecutor_rebuttal": reb_text,
            "judge_reasoning": b.get("judge_reasoning"),
        }
        if b
        else None
    )

    rc = _repo_ctx(r)
    callee_names = rc.get("callee_names")
    if callee_names is None and isinstance(rc.get("callees"), list):
        callee_names = [c.get("name") for c in rc["callees"] if isinstance(c, dict) and c.get("name")]
    callee_names = list(callee_names or [])

    findings_brief = [
        {
            "tool": f.get("tool"),
            "rule_id": f.get("rule_id"),
            "severity": f.get("severity"),
            "line": f.get("line"),
            "cwe_ids": f.get("cwe_ids") or [],
            "cpg_status": f.get("cpg_status"),
            "taint_paths": f.get("taint_paths"),
            "unfiltered_flows": f.get("unfiltered_flows"),
            "sanitized_flows": f.get("sanitized_flows"),
            "rag_hits": f.get("rag_hits"),
        }
        for f in (r.get("findings") or [])
        if isinstance(f, dict)
    ]

    n_lines = r.get("n_lines")
    if n_lines is None and r.get("line_start") is not None and r.get("line_end") is not None:
        try:
            n_lines = int(r["line_end"]) - int(r["line_start"]) + 1
        except (TypeError, ValueError):
            n_lines = None

    screen_p = _opt_float(r.get("llm_screen_p"))
    if screen_p is None and screen_ran:
        screen_p = _opt_float(scr.get("p_vulnerable"))

    return {
        "sample_id": r.get("sample_id"),
        "pair_id": r.get("pair_id"),
        "dataset": r.get("dataset"),
        "split": r.get("split"),
        "cwe": r.get("cwe"),
        "family": r.get("family") or families.family(r.get("cwe")),
        "label": r.get("label"),
        "kind": r.get("kind"),
        "function": r.get("function"),
        "path": r.get("path"),
        "n_lines": n_lines,
        "gate_origin": _gate_origin(r),
        "sast_pred": r.get("sast_pred") if r.get("sast_pred") is not None else int(_is_flagged(r)),
        "llm_screen_p": screen_p,
        "board_pred": r.get("board_pred"),
        "judge_pred": _raw_judge_pred(r) if _board_ran(r) else None,
        "p_vulnerable": _opt_float(r.get("p_vulnerable")),
        "fusion_pred": r.get("fusion_pred"),
        "verdict_source": b.get("verdict_source"),
        "screen": screen_out,
        "board": board_out,
        "callee_names": callee_names,
        "findings_brief": findings_brief,
    }


def _error_sort_key(r: dict) -> tuple[float, float, str]:
    pv = _opt_float(r.get("p_vulnerable"))
    sp = _screen_score(r)
    return (
        -(pv if pv is not None else -1.0),
        -(sp if sp is not None else -1.0),
        str(r.get("sample_id") or ""),
    )


def _collect_error_buckets(rows: list[dict]) -> dict[str, list[dict]]:
    buckets: dict[str, list[dict]] = {
        "track2_killed_tps": [],
        "track2_survived_fps": [],
        "track2_guard_capped_tps": [],
        "track2_uncited_killed_tps": [],
        "track2_missed_logic_tps": [],
        "track1_board_killed_tps": [],
        "track1_board_survived_fps": [],
        "reversed_pairs": [],
    }
    by_pair: dict[str, dict[str, dict]] = defaultdict(dict)

    for r in rows:
        flagged = _is_flagged(r)
        origin = _gate_origin(r)
        label = r.get("label")
        bpred = r.get("board_pred")
        b = _board(r)
        scr = _screen(r)
        fgroup = r.get("family_group") or families.group(r.get("cwe"))

        if r.get("pair_id") is not None and r.get("kind") in ("vulnerable", "fixed"):
            by_pair[r["pair_id"]][r["kind"]] = r

        if origin == "llm_screen" and label == 1 and bpred == 0:
            buckets["track2_killed_tps"].append(r)
        if origin == "llm_screen" and label == 0 and bpred == 1:
            buckets["track2_survived_fps"].append(r)
        if not flagged and label == 1 and bool(scr.get("guard_capped")):
            buckets["track2_guard_capped_tps"].append(r)
        if origin == "llm_screen" and label == 1 and b.get("verdict_source") == "track2_uncited":
            buckets["track2_uncited_killed_tps"].append(r)
        if not flagged and origin is None and label == 1 and fgroup == "logic_semantic":
            buckets["track2_missed_logic_tps"].append(r)
        if origin == "sast" and label == 1 and bpred == 0:
            buckets["track1_board_killed_tps"].append(r)
        if origin == "sast" and label == 0 and bpred == 1:
            buckets["track1_board_survived_fps"].append(r)

    rev_pairs: list[tuple[tuple[float, float, str], dict]] = []
    for pid, kinds in by_pair.items():
        vuln, fixed = kinds.get("vulnerable"), kinds.get("fixed")
        if vuln is None or fixed is None:
            continue
        if fixed.get("board_pred") == 1 and vuln.get("board_pred") == 0:
            fp_pv = _opt_float(fixed.get("p_vulnerable"))
            fp_sp = _screen_score(fixed)
            sort_k = (
                -(fp_pv if fp_pv is not None else -1.0),
                -(fp_sp if fp_sp is not None else -1.0),
                str(pid),
            )
            rev_pairs.append((
                sort_k,
                {
                    "pair_id": pid,
                    "dataset": vuln.get("dataset") or fixed.get("dataset"),
                    "cwe": vuln.get("cwe") or fixed.get("cwe"),
                    "family": vuln.get("family") or families.family(vuln.get("cwe")),
                    "vulnerable": _compact_case(vuln),
                    "fixed": _compact_case(fixed),
                },
            ))

    out: dict[str, list[dict]] = {}
    for name in (
        "track2_killed_tps",
        "track2_survived_fps",
        "track2_guard_capped_tps",
        "track2_uncited_killed_tps",
        "track2_missed_logic_tps",
        "track1_board_killed_tps",
        "track1_board_survived_fps",
    ):
        ordered = sorted(buckets[name], key=_error_sort_key)
        out[name] = [_compact_case(r) for r in ordered]
    rev_pairs.sort(key=lambda item: item[0])
    out["reversed_pairs"] = [item[1] for item in rev_pairs]
    return out


def error_cases(rows: list[dict], max_per_bucket: int = 40) -> dict[str, list[dict]]:
    """Extract up to `max_per_bucket` highest-confidence failure cases per bucket."""
    full = _collect_error_buckets(rows)
    return {k: v[:max_per_bucket] for k, v in full.items()}


# ── 5. Top-level diagnostics bundle ──────────────────────────────────────────

def build_diagnostics(rows: list[dict], split_name: str = "test", max_per_bucket: int = 40) -> dict:
    """Assemble the complete diagnostics bundle for a split."""
    full_buckets = _collect_error_buckets(rows)
    return {
        "split": split_name,
        "samples": len(rows),
        "funnel": pipeline_funnel(rows),
        "track2": track2_diagnostics(rows),
        "timing": stage_timing_summary(rows),
        "error_case_counts": {k: len(v) for k, v in full_buckets.items()},
        "error_cases": {k: v[:max_per_bucket] for k, v in full_buckets.items()},
    }


# ── 6. Markdown rendering ────────────────────────────────────────────────────

def _fmt_f(val: float | None, digits: int = 3) -> str:
    return "—" if val is None else f"{val:.{digits}f}"


def _fmt_pct(val: float | None) -> str:
    return "—" if val is None else f"{val:.1%}"


def _fmt_count_rate(count: int, rate: float | None) -> str:
    return f"{count} ({rate:.1%})" if rate is not None else str(count)


def render_diagnostics_markdown(diag: dict) -> list[str]:
    """Render scannable GitHub-flavored Markdown tables for a split's diagnostics."""
    if not diag or not diag.get("samples"):
        return ["_No evaluated samples available for diagnostics._"]

    L: list[str] = []
    funnel = diag.get("funnel") or {}
    t2_diag = diag.get("track2") or {}
    timing = diag.get("timing")
    counts = diag.get("error_case_counts") or {}

    # 1. Pipeline Funnel
    tot = funnel.get("total") or {}
    t1 = funnel.get("track1_sast") or {}
    t2 = funnel.get("track2_sast_negative") or {}
    comb = funnel.get("combined_e2e") or {}

    L += [
        "### Pipeline Funnel (Track 1 vs Track 2 vs Combined)",
        "",
        "| Stage | Volume | TP | FP | Precision | Recall / Keep | FPR | MCC |",
        "|---|---|---|---|---|---|---|---|",
        f"| Total split (`{diag.get('split', 'test')}`) | {tot.get('n', 0)} ({tot.get('vulnerable', 0)}V / {tot.get('fixed', 0)}F) "
        f"| — | — | — | — | — | — |",
    ]
    g1 = t1.get("gate_entering") or {}
    rj1 = t1.get("board_raw_judge") or {}
    bf1 = t1.get("board_final") or {}
    fu1 = t1.get("fusion")
    tot_v = tot.get("vulnerable") or 0
    tot_f = tot.get("fixed") or 0
    L.append(
        f"| Track 1 — SAST gate entering | {g1.get('n', 0)} | {g1.get('tp', 0)} | {g1.get('fp', 0)} "
        f"| {_fmt_f(g1.get('precision'))} | {_fmt_pct(_safe_rate(g1.get('tp', 0), tot_v))} of V "
        f"| {_fmt_f(_safe_rate(g1.get('fp', 0), tot_f))} | — |"
    )
    L.append(
        f"| Track 1 — Raw Judge vote | {rj1.get('n', 0)} | {rj1.get('tp', 0)} | {rj1.get('fp', 0)} "
        f"| {_fmt_f(rj1.get('precision'))} | {_fmt_pct(_safe_rate(rj1.get('tp', 0), g1.get('tp', 0)))} of T1 TP | — | — |"
    )
    L.append(
        f"| Track 1 — Board final | {bf1.get('n', 0)} | {bf1.get('tp', 0)} | {bf1.get('fp', 0)} "
        f"| {_fmt_f(bf1.get('precision'))} | {_fmt_pct(bf1.get('recall_of_pool'))} of T1 TP | — | {_fmt_f(bf1.get('mcc'))} |"
    )
    if fu1 is not None:
        L.append(
            f"| Track 1 — Fusion | {fu1.get('n', 0)} | {fu1.get('tp', 0)} | {fu1.get('fp', 0)} "
            f"| {_fmt_f(fu1.get('precision'))} | {_fmt_pct(fu1.get('recall_of_pool'))} of T1 TP | — | {_fmt_f(fu1.get('mcc'))} |"
        )

    p2 = t2.get("pool") or {}
    s2 = t2.get("screened") or {}
    e2 = t2.get("escalated") or {}
    rj2 = t2.get("board_raw_judge") or {}
    bf2 = t2.get("board_final") or {}
    fu2 = t2.get("fusion")
    L.append(
        f"| Track 2 — SAST-negative pool | {p2.get('n', 0)} ({p2.get('vulnerable', 0)}V / {p2.get('fixed', 0)}F) "
        f"| — | — | — | — | — | — |"
    )
    L.append(
        f"| Track 2 — Screened | {s2.get('n', 0)} ({s2.get('vulnerable', 0)}V / {s2.get('fixed', 0)}F) "
        f"| — | — | — | — | — | — |"
    )
    L.append(
        f"| Track 2 — Escalated to Board | {e2.get('n', 0)} | {e2.get('tp', 0)} | {e2.get('fp', 0)} "
        f"| {_fmt_f(e2.get('precision'))} | {_fmt_pct(e2.get('recall_of_missed'))} of missed | {_fmt_f(e2.get('fpr'))} | — |"
    )
    L.append(
        f"| Track 2 — Raw Judge vote | {rj2.get('n', 0)} | {rj2.get('tp', 0)} | {rj2.get('fp', 0)} "
        f"| {_fmt_f(rj2.get('precision'))} | {_fmt_pct(_safe_rate(rj2.get('tp', 0), e2.get('tp', 0)))} TP kept | — | — |"
    )
    L.append(
        f"| Track 2 — Board final | {bf2.get('n', 0)} | {bf2.get('tp', 0)} | {bf2.get('fp', 0)} "
        f"| {_fmt_f(bf2.get('precision'))} | {_fmt_pct(bf2.get('keep_rate_tp'))} TP / {_fmt_pct(bf2.get('keep_rate_fp'))} FP | — | — |"
    )
    if fu2 is not None:
        L.append(
            f"| Track 2 — Fusion | {fu2.get('n', 0)} | {fu2.get('tp', 0)} | {fu2.get('fp', 0)} "
            f"| {_fmt_f(fu2.get('precision'))} | {_fmt_pct(fu2.get('keep_rate_tp'))} TP / {_fmt_pct(fu2.get('keep_rate_fp'))} FP | — | — |"
        )

    cb = comb.get("board") or {}
    cf = comb.get("fusion")
    L.append(
        f"| **Combined E2E — Board** | {cb.get('tp', 0) + cb.get('fp', 0)} | {cb.get('tp', 0)} | {cb.get('fp', 0)} "
        f"| {_fmt_f(cb.get('precision'))} | {_fmt_f(cb.get('recall'))} (J={cb.get('youden', 0.0):+.3f}) "
        f"| {_fmt_f(cb.get('fpr'))} | {_fmt_f(cb.get('mcc'))} |"
    )
    if cf is not None:
        L.append(
            f"| **Combined E2E — Fusion** | {cf.get('tp', 0) + cf.get('fp', 0)} | {cf.get('tp', 0)} | {cf.get('fp', 0)} "
            f"| {_fmt_f(cf.get('precision'))} | {_fmt_f(cf.get('recall'))} (J={cf.get('youden', 0.0):+.3f}) "
            f"| {_fmt_f(cf.get('fpr'))} | {_fmt_f(cf.get('mcc'))} |"
        )
    L.append("")

    # 2. Track 2 Screen Threshold Sweep
    sweep = t2_diag.get("threshold_sweep") or []
    if sweep and (s2.get("n", 0) > 0 or any(e.get("n_flagged", 0) > 0 for e in sweep)):
        L += [
            "### Track 2 Screen Threshold Sweep (SAST-negative pool)",
            "",
            "| Threshold | Flagged | TP | FP | Precision | Recall of SAST-missed | FPR | MCC |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for row in sweep:
            L.append(
                f"| ≥ {row['threshold']:.2f} | {row['n_flagged']} | {row['tp']} | {row['fp']} "
                f"| {_fmt_f(row['precision'])} | {_fmt_f(row['recall_of_missed'])} "
                f"| {_fmt_f(row['fpr'])} | {_fmt_f(row['mcc'])} |"
            )
        L.append("")

    # 3. Guard-Check Cap, Verdict Sources & Prosecutor Rebuttal
    gci = t2_diag.get("guard_check_impact") or {}
    vs = t2_diag.get("verdict_sources") or {}
    pr = t2_diag.get("prosecutor_rebuttal") or {}
    has_gci = gci.get("n_screened", 0) > 0
    has_vs = any(bool(v) for v in vs.values())
    has_pr = any((d or {}).get("n", 0) > 0 for d in pr.values())

    if has_gci or has_vs or has_pr:
        L += ["### Guard-Check Cap, Verdict Sources & Prosecutor Rebuttal", ""]
    if has_gci:
        L += [
            "**Track 2 Guard-Check Score Cap** (screened SAST-negative functions)",
            "",
            "| Screened | Capped total | Capped Vulnerable (TPs suppressed) | Capped Fixed (FPs prevented) "
            "| FP suppression precision | Uncapped (V / F) |",
            "|---|---|---|---|---|---|",
            f"| {gci.get('n_screened', 0)} | {gci.get('capped_total', 0)} | {gci.get('capped_vulnerable', 0)} "
            f"| {gci.get('capped_fixed', 0)} | {_fmt_f(gci.get('fp_suppression_precision'))} "
            f"| {gci.get('uncapped_vulnerable', 0)} / {gci.get('uncapped_fixed', 0)} |",
            "",
        ]
    if has_vs:
        L += [
            "**Verdict Sources by Track**",
            "",
            "| Track | Verdict source | Functions | Vulnerable | Fixed | Predicted vulnerable |",
            "|---|---|---|---|---|---|",
        ]
        for track in ("sast", "llm_screen"):
            for src, st in (vs.get(track) or {}).items():
                L.append(
                    f"| `{track}` | `{src}` | {st['n']} | {st['vulnerable']} | {st['fixed']} | {st['predicted_vuln']} |"
                )
        L.append("")
    if has_pr:
        L += [
            "**Prosecutor Rebuttal by Track**",
            "",
            "| Track | Recorded (V / F) | `raw_path=True` (V / F) | `patch_verified=True` (V / F) | Parse failed |",
            "|---|---|---|---|---|",
        ]
        for track in ("sast", "llm_screen"):
            d = pr.get(track) or {}
            if not d.get("n"):
                continue
            rp_s = (
                f"{_fmt_count_rate(d['raw_path_vulnerable'], d.get('raw_path_vulnerable_rate'))} / "
                f"{_fmt_count_rate(d['raw_path_fixed'], d.get('raw_path_fixed_rate'))}"
            )
            pv_s = (
                f"{_fmt_count_rate(d['patch_verified_vulnerable'], d.get('patch_verified_vulnerable_rate'))} / "
                f"{_fmt_count_rate(d['patch_verified_fixed'], d.get('patch_verified_fixed_rate'))}"
            )
            L.append(
                f"| `{track}` | {d['n']} ({d['vulnerable']} / {d['fixed']}) | {rp_s} | {pv_s} "
                f"| {_fmt_count_rate(d['parse_failed'], d.get('parse_failed_rate'))} |"
            )
        L.append("")

    # 4. Anchor, Joern Taint & Cross-File Callee Stratification
    acpg = t2_diag.get("anchor_and_cpg_impact") or {}
    cal = t2_diag.get("callee_context_impact") or {}
    has_t2_esc = e2.get("n", 0) > 0
    has_cal = sum((cal.get(k) or {}).get("n", 0) for k in ("with_cross_file_callees", "without_cross_file_callees")) > 0
    if has_t2_esc or has_cal:
        L += ["### Anchor, Joern Taint & Cross-File Callee Stratification", ""]
    if has_t2_esc:
        L += [
            "**Track 2 Escalated Functions — Anchor Grounding & Joern Taint Flow**",
            "",
            "| Stratum | Escalated n | TP | FP | Board TP | Board FP | Board Precision | CPG Taint Rate |",
            "|---|---|---|---|---|---|---|---|",
        ]
        ag = acpg.get("anchor_grounded") or {}
        tf = acpg.get("has_taint_flow") or {}
        for label_txt, d in (
            ("Anchor grounded = True", ag.get("true") or {}),
            ("Anchor grounded = False", ag.get("false") or {}),
            ("Has Joern taint flow = True", tf.get("true") or {}),
            ("Has Joern taint flow = False", tf.get("false") or {}),
        ):
            L.append(
                f"| {label_txt} | {d.get('n', 0)} | {d.get('tp', 0)} | {d.get('fp', 0)} "
                f"| {d.get('board_tp', 0)} | {d.get('board_fp', 0)} "
                f"| {_fmt_f(d.get('board_precision'))} | {_fmt_pct(d.get('cpg_taint_rate'))} |"
            )
        L.append("")
    if has_cal:
        L += [
            "**Cross-File Callee Context Impact (all Board-evaluated functions)**",
            "",
            "| Stratum | Functions | Board TP | Board FP | Board TN | Board FN | Precision | MCC |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for label_txt, key in (
            ("Has cross-file callees (>0)", "with_cross_file_callees"),
            ("No cross-file callees (0)", "without_cross_file_callees"),
        ):
            d = cal.get(key) or {}
            L.append(
                f"| {label_txt} | {d.get('n', 0)} | {d.get('board_tp', 0)} | {d.get('board_fp', 0)} "
                f"| {d.get('board_tn', 0)} | {d.get('board_fn', 0)} "
                f"| {_fmt_f(d.get('precision'))} | {_fmt_f(d.get('mcc'))} |"
            )
        L.append("")

    # 5. Top Track 2 SAST-Missed CWEs
    cwe_bd = t2_diag.get("cwe_track2_breakdown") or {}
    if cwe_bd:
        L += [
            "### Top Track 2 SAST-Missed CWEs",
            "",
            "| CWE | Family | SAST-neg n | Missed Vulnerable | Screen TP | Screen FP | Board TP | Board FP |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for cwe, d in cwe_bd.items():
            L.append(
                f"| {cwe} | {d.get('family', 'unknown')} | {d['n']} | {d['vulnerable']} "
                f"| {d['screen_tp']} | {d['screen_fp']} | {d['board_tp']} | {d['board_fp']} |"
            )
        L.append("")

    # 6. Stage Latency Summary (only when timing present)
    if timing:
        L += [
            "### Stage Latency Summary",
            "",
            "| Stage | Non-zero n | Mean (all, s) | Mean (non-zero, s) | p50 (non-zero, s) | p95 (non-zero, s) | Total (h) |",
            "|---|---|---|---|---|---|---|",
        ]
        for stage, st in timing.items():
            L.append(
                f"| `{stage}` | {st['n_nonzero']} | {st['mean_all']:.2f} | {st['mean_nonzero']:.2f} "
                f"| {st['p50_nonzero']:.2f} | {st['p95_nonzero']:.2f} | {st['total_hours']:.3f} |"
            )
        L.append("")

    # 7. Error Case Bucket Counts
    if counts:
        L += [
            "### Error Case Buckets",
            "",
            "Highest-confidence failure cases (up to 40 per bucket) are exported to `diagnostics_latest.json`.",
            "",
            "| Bucket | Total count | Description |",
            "|---|---|---|",
        ]
        for bucket, n in counts.items():
            L.append(f"| `{bucket}` | {n} | {ERROR_BUCKET_DESCRIPTIONS.get(bucket, '')} |")
        L.append("")

    return L
