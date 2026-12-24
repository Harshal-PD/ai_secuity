"""
    python -m hackersec.evaluation.realworld build    # phase 1: needs internet
    python -m hackersec.evaluation.realworld run      # phase 2: offline pipeline
    python -m hackersec.evaluation.realworld report   # any time, even mid-run
    python -m hackersec.evaluation.realworld status [--detailed]
    python -m hackersec.evaluation.realworld inspect [--bucket NAME] [--split test|dev|all] [--cwe CWE-863] [--limit 10] [--json]
    python -m hackersec.evaluation.realworld check    # is Ollama on GPU and Joern up?
"""

import argparse
from collections import Counter, defaultdict
import inspect as py_inspect
import json
import logging
import math
import os
import re
import sys
import time

from hackersec.evaluation.realworld import families, state

_BUCKET_DESCRIPTIONS = {
    "track2_killed_tps": "Track 2 escalated TPs dismissed by Board",
    "track2_survived_fps": "Track 2 escalated FPs convicted by Board",
    "track2_guard_capped_tps": "SAST-negative TPs capped by Screen guard check",
    "track2_uncited_killed_tps": "Track 2 TPs dropped by strict citation check",
    "track2_missed_logic_tps": "Logic/semantic TPs missed by SAST & Track 2 Screen",
    "track1_board_killed_tps": "SAST-flagged TPs dismissed by Board",
    "track1_board_survived_fps": "SAST-flagged FPs convicted by Board",
    "reversed_pairs": "Pairs where fixed was flagged and vulnerable cleared",
}
_CANONICAL_BUCKETS = tuple(_BUCKET_DESCRIPTIONS.keys())
_STAGE_ORDER = ("screen", "cpg", "rag", "board")
_CWE_NUM_RE = re.compile(r"(\d+)")


def _logging() -> None:
    state.RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s", "%Y-%m-%d %H:%M:%S")
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    for handler in (logging.StreamHandler(sys.stdout), logging.FileHandler(state.LOG_PATH, encoding="utf-8")):
        handler.setFormatter(fmt)
        root.addHandler(handler)
    for noisy in ("httpx", "urllib3", "huggingface_hub", "sentence_transformers", "filelock", "fsspec"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


# ── Defensive record extractors ─────────────────────────────────────────────

def _board_dict(r: dict) -> dict:
    b = r.get("board")
    return b if isinstance(b, dict) else {}


def _screen_dict(r: dict) -> dict:
    for key in ("llm_screen", "screen"):
        s = r.get(key)
        if isinstance(s, dict):
            return s
    return {}


def _gate_origin(r: dict) -> str | None:
    origin = r.get("gate_origin")
    if origin in ("sast", "llm_screen"):
        return origin
    if "gate_origin" not in r and (r.get("n_findings") or 0) > 0:
        return "sast"
    return None


def _board_pred(r: dict) -> int:
    return int(bool(r.get("board_pred")))


def _verdict_source(r: dict) -> str | None:
    b = _board_dict(r)
    return b.get("verdict_source") or r.get("verdict_source")


def _prosecutor_raw_path(r: dict) -> bool | None:
    b = _board_dict(r)
    for val in (
        b.get("prosecutor_raw_path"),
        b.get("raw_path"),
        (b.get("prosecutor_rebuttal") or {}).get("raw_path") if isinstance(b.get("prosecutor_rebuttal"), dict) else None,
        r.get("prosecutor_raw_path"),
    ):
        if val is not None:
            return bool(val)
    return None


def _patch_verified(r: dict) -> bool | None:
    b = _board_dict(r)
    for val in (
        b.get("prosecutor_patch_verified"),
        b.get("patch_verified"),
        (b.get("prosecutor_rebuttal") or {}).get("patch_verified")
        if isinstance(b.get("prosecutor_rebuttal"), dict)
        else None,
        r.get("prosecutor_patch_verified"),
        r.get("patch_verified"),
    ):
        if val is not None:
            return bool(val)
    return None


def _defender_evidence_fields(r: dict) -> tuple[str, bool | None, str, str | None]:
    b = _board_dict(r)
    ev_raw = b.get("defender_evidence") if "defender_evidence" in b else r.get("defender_evidence")
    quote = ""
    grounded = None
    reason = ""
    location = b.get("evidence_location")
    if isinstance(ev_raw, dict):
        quote = str(ev_raw.get("quote") or ev_raw.get("text") or ev_raw.get("sanitization_evidence") or "").strip()
        grounded = ev_raw.get("grounded")
        reason = str(ev_raw.get("reason") or "").strip()
        location = location or ev_raw.get("location")
    elif isinstance(ev_raw, str):
        quote = ev_raw.strip()

    if not quote:
        for cand in (
            b.get("sanitization_evidence"),
            (b.get("defender") or {}).get("sanitization_evidence") if isinstance(b.get("defender"), dict) else None,
            b.get("defender_matched_span"),
        ):
            if cand:
                quote = str(cand).strip()
                break

    ev_check = b.get("evidence_check") if isinstance(b.get("evidence_check"), dict) else {}
    if grounded is None:
        for cand in (b.get("evidence_grounded"), ev_check.get("grounded"), r.get("evidence_grounded")):
            if cand is not None:
                grounded = bool(cand)
                break
    if not reason:
        for cand in (b.get("evidence_reason"), ev_check.get("reason"), r.get("evidence_reason")):
            if cand:
                reason = str(cand).strip()
                break
    return quote, grounded, reason, location


def _pct(num: int, den: int) -> str:
    return f"{100.0 * num / den:.1f}%" if den else "-"


def _clf_metrics(rows: list[dict], pred_fn) -> dict:
    tp = fp = tn = fn = 0
    for r in rows:
        y = r.get("label")
        if y not in (0, 1):
            continue
        p = int(bool(pred_fn(r)))
        if p == 1 and y == 1:
            tp += 1
        elif p == 1 and y == 0:
            fp += 1
        elif p == 0 and y == 0:
            tn += 1
        else:
            fn += 1
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / denom if denom else 0.0
    return {
        "n": tp + fp + tn + fn,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": prec,
        "recall": rec,
        "fpr": fpr,
        "mcc": mcc,
        "youden": rec - fpr,
    }


def _load_split_map() -> dict[str, dict]:
    saved = state.read_json(state.ROOT / "splits.json", {}) or {}
    pairs = saved.get("pairs")
    return pairs if isinstance(pairs, dict) else {}


def _enriched_ok_rows(results: dict[str, dict], samples: list[dict] | None = None) -> list[dict]:
    split_map = _load_split_map()
    sample_map = {s["sample_id"]: s for s in (samples or []) if "sample_id" in s}
    rows = []
    for r in results.values():
        if r.get("status") != "ok":
            continue
        row = dict(r)
        if not row.get("split") and row.get("pair_id") in split_map:
            row["split"] = split_map[row["pair_id"]].get("split")
        if not row.get("function"):
            s = sample_map.get(row.get("sample_id"))
            if s and s.get("function"):
                row["function"] = s["function"]
            elif row.get("pair_id") and ":" in str(row["pair_id"]):
                row["function"] = str(row["pair_id"]).rsplit(":", 1)[-1]
        rows.append(row)
    return rows


def _stage_latency_averages(ok_rows: list[dict], live_metrics: dict | None = None) -> dict[str, tuple[float, int | None]]:
    """Return {stage: (mean_seconds, count_or_None)} for screen/cpg/rag/board."""
    stage_rows = [r for r in ok_rows if isinstance(r.get("stage_seconds"), dict) and r["stage_seconds"]]
    out: dict[str, tuple[float, int | None]] = {}
    if stage_rows:
        active_preds = {
            "screen": lambda r: _screen_dict(r).get("status") in ("success", "failed_parsing"),
            "cpg": lambda r: r.get("cpg_status") not in (None, "skipped"),
            "rag": lambda r: (r.get("n_active_findings") or 0) > 0 or bool(r.get("findings")),
            "board": lambda r: bool(_board_dict(r)) or _gate_origin(r) is not None,
        }
        for stage in _STAGE_ORDER:
            # Prefer records where the stage key was explicitly logged; if a runner
            # also logs 0.0 on skipped samples, restrict to active samples when present.
            present = [r for r in stage_rows if isinstance(r["stage_seconds"].get(stage), (int, float))]
            if not present:
                continue
            active = [r for r in present if active_preds[stage](r)]
            chosen = active if active else present
            vals = [float(r["stage_seconds"][stage]) for r in chosen]
            out[stage] = (sum(vals) / len(vals), len(vals))
        return out

    avg_from_status = (live_metrics or {}).get("avg_stage_seconds")
    if isinstance(avg_from_status, dict):
        for stage in _STAGE_ORDER:
            val = avg_from_status.get(stage)
            if isinstance(val, (int, float)):
                out[stage] = (float(val), None)
    return out


def _print_track_detailed(label: str, rows: list[dict]) -> None:
    if not rows:
        print(f"  {label:<10} : no candidates yet")
        return
    vs_counts = Counter(_verdict_source(r) or "unknown" for r in rows)
    vs_str = ", ".join(f"{k}={v}" for k, v in vs_counts.most_common(6))
    print(f"  {label:<10} verdict_source : {vs_str}")

    def _flag_summary(extractor) -> str:
        known = [(r, extractor(r)) for r in rows]
        known = [(r, v) for r, v in known if v is not None]
        if not known:
            return "n/a"
        trues = sum(1 for _, v in known if v)
        vuln = [(r, v) for r, v in known if r.get("label") == 1]
        fixed = [(r, v) for r, v in known if r.get("label") == 0]
        v_true = sum(1 for _, v in vuln if v)
        f_true = sum(1 for _, v in fixed if v)
        return f"{trues}/{len(known)} ({_pct(trues, len(known))}) [V:{v_true}/{len(vuln)}, F:{f_true}/{len(fixed)}]"

    print(
        f"  {label:<10} prosecutor     : "
        f"raw_path={_flag_summary(_prosecutor_raw_path)}  "
        f"patch_verified={_flag_summary(_patch_verified)}"
    )


def _status(detailed: bool = False) -> int:
    status = state.read_json(state.STATUS_PATH, {}) or {}
    samples = state.load_samples()
    results = state.load_results()
    counts = {}
    for r in results.values():
        counts[r.get("status")] = counts.get(r.get("status"), 0) + 1

    print(f"phase         : {status.get('phase', 'not started')}  ({status.get('detail') or '-'})")
    print(f"last update   : {status.get('updated_at', '-')}")
    if status.get("pipeline"):
        print(f"pipeline      : {status['pipeline']}, {status.get('workers', 1)} workers")
    if status.get("waiting_for"):
        print(f"WAITING FOR   : {status['waiting_for']} — {status.get('waiting_context') or ''} "
              f"({status.get('waited_seconds', 0)}s)")
    build = state.read_json(state.BUILD_PROGRESS_PATH, {}) or {}
    for name, dp in build.items():
        print(f"dataset       : {name:<9} {dp.get('pairs', 0)}/{dp.get('target', '?')} pairs "
              f"from {len(dp.get('done', []))}/{dp.get('commits_total', '?')} commits tried"
              f"{'  (exhausted)' if dp.get('exhausted') else ''}")
    print(f"samples       : {len(samples)} functions")
    done = sum(counts.values())
    pct = f"{100 * done / len(samples):.1f}%" if samples else "-"
    print(f"evaluated     : {done}/{len(samples)} ({pct})  " + "  ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    if status.get("eta_hours") is not None:
        print(f"speed / ETA   : {status.get('sec_per_sample')} s per sample, ~{status['eta_hours']} h remaining")
    if status.get("llm_tokens_per_sec") is not None:
        gpu = status.get("llm_gpu_fraction")
        print(f"LLM health    : {status['llm_tokens_per_sec']} tokens/s, "
              f"{'?' if gpu is None else f'{100 * gpu:.0f}%'} of the model on GPU")
    if status.get("sast_prescan"):
        print(f"SAST prescan  : {status['sast_prescan']}")
    splits = {}
    for r in results.values():
        if r.get("split"):
            splits[r["split"]] = splits.get(r["split"], 0) + 1
    if splits:
        print("by split      : " + "  ".join(f"{k}={v}" for k, v in sorted(splits.items())))

    ok_rows = _enriched_ok_rows(results, samples)
    live_metrics = status.get("live_metrics") if isinstance(status.get("live_metrics"), dict) else None

    if not ok_rows:
        if live_metrics:
            print("\nLive metrics (from status.json):")
            print("  " + "  ".join(f"{k}={v}" for k, v in live_metrics.items() if k != "avg_stage_seconds"))
            if isinstance(live_metrics.get("avg_stage_seconds"), dict) and live_metrics["avg_stage_seconds"]:
                lat = "  ".join(f"{k}={v:.2f}s" for k, v in live_metrics["avg_stage_seconds"].items())
                print(f"stage latency : {lat}")
        return 0

    # ── Track 1 (SAST) ──────────────────────────────────────────────────────
    t1 = [r for r in ok_rows if _gate_origin(r) == "sast"]
    t1_v = sum(1 for r in t1 if r.get("label") == 1)
    t1_f = sum(1 for r in t1 if r.get("label") == 0)
    t1_m = _clf_metrics(t1, _board_pred)
    print("\nTrack 1 (SAST):")
    print(f"  flagged       : {len(t1)} (vuln={t1_v}, fixed={t1_f})")
    print(
        f"  Board         : TP={t1_m['tp']} FP={t1_m['fp']} TN={t1_m['tn']} FN={t1_m['fn']}  "
        f"Prec={t1_m['precision']:.3f}  Rec={t1_m['recall']:.3f}  MCC={t1_m['mcc']:+.3f}"
    )

    # ── Track 2 (Soft LLM Screen) ───────────────────────────────────────────
    screened = [r for r in ok_rows if _screen_dict(r).get("status") in ("success", "failed_parsing")]
    skipped_sast = sum(1 for r in ok_rows if _screen_dict(r).get("status") == "skipped_sast")
    t2 = [r for r in ok_rows if _gate_origin(r) == "llm_screen"]
    t2_v = sum(1 for r in t2 if r.get("label") == 1)
    t2_f = sum(1 for r in t2 if r.get("label") == 0)
    anchor_grounded = sum(1 for r in t2 if _screen_dict(r).get("anchor_grounded"))

    scr_vuln = [r for r in screened if r.get("label") == 1]
    scr_fixed = [r for r in screened if r.get("label") == 0]
    gc_all = sum(1 for r in screened if _screen_dict(r).get("guard_capped"))
    gc_vuln = sum(1 for r in scr_vuln if _screen_dict(r).get("guard_capped"))
    gc_fixed = sum(1 for r in scr_fixed if _screen_dict(r).get("guard_capped"))

    uncited = [r for r in t2 if _verdict_source(r) == "track2_uncited"]
    uncited_v = sum(1 for r in uncited if r.get("label") == 1)
    uncited_f = sum(1 for r in uncited if r.get("label") == 0)

    t2_anchors = [f for r in t2 for f in (r.get("findings") or []) if f.get("tool") == "llm_screen"]
    t2_taint_hits = sum(1 for f in t2_anchors if (f.get("taint_paths") or 0) > 0)
    t2_m = _clf_metrics(t2, _board_pred)

    print("\nTrack 2 (Soft LLM Screen):")
    print(
        f"  screened      : {len(screened)}  skipped (SAST)={skipped_sast}  "
        f"escalated={len(t2)} ({_pct(len(t2), len(screened))}) [vuln={t2_v}, fixed={t2_f}]"
    )
    print(
        f"  anchor ground : {anchor_grounded}/{len(t2)} ({_pct(anchor_grounded, len(t2))})  "
        f"Joern taint hits={t2_taint_hits}/{len(t2_anchors)} ({_pct(t2_taint_hits, len(t2_anchors))})"
    )
    print(
        f"  guard-capped  : {gc_all}/{len(screened)} ({_pct(gc_all, len(screened))})  "
        f"[vuln={gc_vuln}/{len(scr_vuln)} ({_pct(gc_vuln, len(scr_vuln))}), "
        f"fixed={gc_fixed}/{len(scr_fixed)} ({_pct(gc_fixed, len(scr_fixed))})]"
    )
    print(f"  uncited drops : {len(uncited)} (vuln={uncited_v}, fixed={uncited_f})")
    print(
        f"  Board         : TP={t2_m['tp']} FP={t2_m['fp']} TN={t2_m['tn']} FN={t2_m['fn']}  "
        f"Prec={t2_m['precision']:.3f}  Rec={t2_m['recall']:.3f}  MCC={t2_m['mcc']:+.3f}"
    )

    # ── Combined End-to-End ─────────────────────────────────────────────────
    dev_rows = [r for r in ok_rows if r.get("split") == "dev"]
    test_rows = [r for r in ok_rows if r.get("split") == "test"]
    if dev_rows and test_rows:
        e2e_groups = [("dev", dev_rows), ("test", test_rows), ("all", ok_rows)]
    elif dev_rows and len(dev_rows) == len(ok_rows):
        e2e_groups = [("dev", dev_rows)]
    elif test_rows and len(test_rows) == len(ok_rows):
        e2e_groups = [("test", test_rows)]
    else:
        e2e_groups = [("all", ok_rows)]

    print("\nCombined End-to-End:")
    for split_name, subset in e2e_groups:
        m = _clf_metrics(subset, _board_pred)
        print(
            f"  {split_name:<4} (n={m['n']:<4}) : "
            f"TP={m['tp']} FP={m['fp']} TN={m['tn']} FN={m['fn']}  "
            f"Prec={m['precision']:.3f}  Rec={m['recall']:.3f}  FPR={m['fpr']:.3f}  "
            f"MCC={m['mcc']:+.3f}  J={m['youden']:+.3f}"
        )

    # ── Token usage ─────────────────────────────────────────────────────────
    tok_buckets = {k: {"total": 0, "calls": 0} for k in ("screen", "board", "baselines")}
    has_tokens = False
    for r in ok_rows:
        toks = r.get("tokens")
        if not isinstance(toks, dict):
            continue
        has_tokens = True
        for bname, part in toks.items():
            if not isinstance(part, dict):
                continue
            tot = int(part.get("prompt") or 0) + int(part.get("completion") or 0)
            calls = int(part.get("calls") or 0)
            dest = bname if bname in ("screen", "board") else "baselines"
            tok_buckets[dest]["total"] += tot
            tok_buckets[dest]["calls"] += calls
    if has_tokens:
        s_tot, s_calls = tok_buckets["screen"]["total"], tok_buckets["screen"]["calls"]
        b_tot, b_calls = tok_buckets["board"]["total"], tok_buckets["board"]["calls"]
        base_tot = tok_buckets["baselines"]["total"]
        pipe_tot = s_tot + b_tot
        extra = f"  [baselines={base_tot:,}]" if base_tot else ""
        print(
            f"\ntokens        : screen={s_tot:,} ({s_calls} calls)  "
            f"board={b_tot:,} ({b_calls} calls)  "
            f"total={pipe_tot:,} ({pipe_tot / len(ok_rows):,.0f}/fn){extra}"
        )
    elif live_metrics and live_metrics.get("total_tokens") is not None:
        print(f"\ntokens        : total={int(live_metrics['total_tokens']):,}")

    # ── Stage latency averages ──────────────────────────────────────────────
    stage_avgs = _stage_latency_averages(ok_rows, live_metrics)
    if stage_avgs:
        parts = [
            f"{k}={avg:.2f}s" + (f" (n={cnt})" if cnt is not None else "")
            for k, (avg, cnt) in stage_avgs.items()
        ]
        print("stage latency : " + "  ".join(parts))

    # ── Detailed per-track breakdown ────────────────────────────────────────
    if detailed:
        print("\nDetailed Board Breakdown:")
        _print_track_detailed("Track 1", t1)
        _print_track_detailed("Track 2", t2)

    return 0


# ── Interactive Error Inspection ────────────────────────────────────────────

def _norm_cwe(raw: str | None) -> str | None:
    if not raw:
        return None
    m = _CWE_NUM_RE.search(str(raw))
    return f"CWE-{m.group(1)}" if m else str(raw).strip().upper()


def _normalize_case(item: dict, result_map: dict[str, dict], sample_map: dict[str, dict]) -> dict:
    """Merge a diagnostic summary dict and/or raw result record into one canonical card dict."""
    if isinstance(item.get("vulnerable"), dict) and isinstance(item.get("fixed"), dict):
        v_norm = _normalize_case(item["vulnerable"], result_map, sample_map)
        f_norm = _normalize_case(item["fixed"], result_map, sample_map)
        return {
            "kind": "reversed_pair",
            "pair_id": item.get("pair_id") or v_norm.get("pair_id") or f_norm.get("pair_id"),
            "cwe": item.get("cwe") or v_norm.get("cwe") or f_norm.get("cwe"),
            "function": item.get("function") or v_norm.get("function") or f_norm.get("function"),
            "split": item.get("split") or v_norm.get("split") or f_norm.get("split"),
            "vulnerable": v_norm,
            "fixed": f_norm,
        }

    sid = item.get("sample_id")
    raw = dict(result_map.get(sid) or {}) if sid else {}
    # Overlay item on top of raw so any precomputed diagnostic fields stay intact,
    # while raw fills in nested board/llm_screen details if omitted from summary JSON.
    merged = {**raw, **item}
    raw_brd = raw.get("board") if isinstance(raw.get("board"), dict) else {}
    item_brd = item.get("board") if isinstance(item.get("board"), dict) else {}
    if raw_brd or item_brd:
        merged["board"] = {**raw_brd, **item_brd}

    raw_scr = raw.get("llm_screen") if isinstance(raw.get("llm_screen"), dict) else {}
    item_scr = (
        item.get("llm_screen")
        if isinstance(item.get("llm_screen"), dict)
        else (item.get("screen") if isinstance(item.get("screen"), dict) else {})
    )
    if raw_scr or item_scr:
        merged["llm_screen"] = {**raw_scr, **item_scr}

    sample = sample_map.get(sid) if sid else None
    pair_id = merged.get("pair_id") or (sample or {}).get("pair_id")
    fn = merged.get("function") or (sample or {}).get("function")
    if not fn and pair_id and ":" in str(pair_id):
        fn = str(pair_id).rsplit(":", 1)[-1]

    scr = _screen_dict(merged)
    brd = _board_dict(merged)
    def_quote, ev_grounded, ev_reason, ev_loc = _defender_evidence_fields(merged)

    target_line = merged.get("target_line") if merged.get("target_line") is not None else scr.get("target_line")
    code_span = merged.get("code_span") or scr.get("code_span") or ""
    anchor_grounded = (
        merged.get("anchor_grounded")
        if merged.get("anchor_grounded") is not None
        else scr.get("anchor_grounded")
    )
    existing_guard = merged.get("existing_guard") or scr.get("existing_guard") or ""
    why_guard_fails = merged.get("why_guard_fails") or scr.get("why_guard_fails") or ""
    guard_capped = (
        merged.get("guard_capped")
        if merged.get("guard_capped") is not None
        else scr.get("guard_capped")
    )
    llm_screen_p = merged.get("llm_screen_p")
    if llm_screen_p is None:
        llm_screen_p = scr.get("p_vulnerable")
    judge_reasoning = merged.get("judge_reasoning") or brd.get("judge_reasoning") or ""

    return {
        "sample_id": sid or "-",
        "pair_id": pair_id or "-",
        "split": merged.get("split"),
        "cwe": merged.get("cwe") or (sample or {}).get("cwe") or "unknown",
        "function": fn or "-",
        "label": merged.get("label"),
        "kind": merged.get("kind") or ("vulnerable" if merged.get("label") == 1 else "fixed" if merged.get("label") == 0 else None),
        "board_pred": merged.get("board_pred"),
        "gate_origin": _gate_origin(merged),
        "llm_screen_p": llm_screen_p,
        "target_line": target_line,
        "code_span": code_span,
        "anchor_grounded": anchor_grounded,
        "existing_guard": existing_guard,
        "why_guard_fails": why_guard_fails,
        "guard_capped": guard_capped,
        "defender_evidence": def_quote,
        "evidence_grounded": ev_grounded,
        "evidence_reason": ev_reason,
        "evidence_location": ev_loc,
        "prosecutor_raw_path": _prosecutor_raw_path(merged),
        "patch_verified": _patch_verified(merged),
        "verdict_source": _verdict_source(merged),
        "p_vulnerable": merged.get("p_vulnerable"),
        "judge_reasoning": judge_reasoning,
    }


def _compute_fallback_buckets(rows: list[dict], result_map: dict[str, dict], sample_map: dict[str, dict]) -> dict[str, list[dict]]:
    buckets: dict[str, list[dict]] = {name: [] for name in _CANONICAL_BUCKETS}
    by_pair: dict[str, dict[str, dict]] = defaultdict(dict)

    for r in rows:
        origin = _gate_origin(r)
        label = r.get("label")
        pred = _board_pred(r)
        sast_pred = bool(r.get("sast_pred")) or origin == "sast"
        scr = _screen_dict(r)
        vs = _verdict_source(r)
        if r.get("pair_id") and r.get("kind") in ("vulnerable", "fixed"):
            by_pair[r["pair_id"]][r["kind"]] = r

        if origin == "llm_screen" and label == 1 and pred == 0:
            buckets["track2_killed_tps"].append(_normalize_case(r, result_map, sample_map))
            if vs == "track2_uncited":
                buckets["track2_uncited_killed_tps"].append(_normalize_case(r, result_map, sample_map))
        if origin == "llm_screen" and label == 0 and pred == 1:
            buckets["track2_survived_fps"].append(_normalize_case(r, result_map, sample_map))
        if label == 1 and not sast_pred and bool(scr.get("guard_capped")):
            buckets["track2_guard_capped_tps"].append(_normalize_case(r, result_map, sample_map))
        if label == 1 and not sast_pred and origin is None and families.group(r.get("cwe")) == "logic_semantic":
            buckets["track2_missed_logic_tps"].append(_normalize_case(r, result_map, sample_map))
        if origin == "sast" and label == 1 and pred == 0:
            buckets["track1_board_killed_tps"].append(_normalize_case(r, result_map, sample_map))
        if origin == "sast" and label == 0 and pred == 1:
            buckets["track1_board_survived_fps"].append(_normalize_case(r, result_map, sample_map))

    for pid, sides in by_pair.items():
        v, f = sides.get("vulnerable"), sides.get("fixed")
        if v is not None and f is not None and _board_pred(v) == 0 and _board_pred(f) == 1:
            v_norm = _normalize_case(v, result_map, sample_map)
            f_norm = _normalize_case(f, result_map, sample_map)
            buckets["reversed_pairs"].append({
                "kind": "reversed_pair",
                "pair_id": pid,
                "cwe": v_norm["cwe"],
                "function": v_norm["function"],
                "split": v_norm["split"],
                "vulnerable": v_norm,
                "fixed": f_norm,
            })
    return buckets


def _unwrap_bucket_dict(raw: dict) -> dict[str, list[dict]] | None:
    if not isinstance(raw, dict) or not raw:
        return None
    out: dict[str, list[dict]] = {}
    for k, v in raw.items():
        if isinstance(v, list):
            out[k] = v
        elif isinstance(v, dict) and isinstance(v.get("cases"), list):
            out[k] = v["cases"]
        elif isinstance(v, dict) and isinstance(v.get("items"), list):
            out[k] = v["items"]
    return out if out else None


def _load_buckets_from_diagnostics_json(
    diag_path,
    eff_split: str,
    result_map: dict[str, dict],
    sample_map: dict[str, dict],
) -> tuple[dict[str, list[dict]], dict[str, int]] | None:
    data = state.read_json(diag_path)
    if not isinstance(data, dict):
        return None

    candidate = None
    total_counts: dict[str, int] = {}

    def _extract_from_split_block(sub: dict) -> tuple[dict[str, list[dict]] | None, dict[str, int]]:
        raw_ec = sub.get("error_cases") if isinstance(sub.get("error_cases"), dict) else sub
        unwrapped = _unwrap_bucket_dict(raw_ec)
        counts = sub.get("error_case_counts") if isinstance(sub.get("error_case_counts"), dict) else {}
        return unwrapped, {k: int(v) for k, v in counts.items() if isinstance(v, (int, float))}

    # 1. Split-keyed layouts: data[split]["error_cases"], data["views"][split]["error_cases"],
    #    data["splits"][split]["error_cases"], data["error_cases"][split].
    for container in (data, data.get("views"), data.get("splits")):
        if not isinstance(container, dict):
            continue
        if isinstance(container.get(eff_split), dict):
            candidate, total_counts = _extract_from_split_block(container[eff_split])
            if candidate:
                break
        if eff_split == "all" and any(isinstance(container.get(sp), dict) for sp in ("test", "dev")):
            merged: dict[str, list[dict]] = defaultdict(list)
            merged_counts: dict[str, int] = defaultdict(int)
            found = False
            for sp in ("test", "dev"):
                if isinstance(container.get(sp), dict):
                    part, part_counts = _extract_from_split_block(container[sp])
                    if part:
                        found = True
                        for bname, items in part.items():
                            merged[bname].extend(items)
                            merged_counts[bname] += part_counts.get(bname, len(items))
            if found:
                candidate, total_counts = dict(merged), dict(merged_counts)
                break

    if candidate is None and isinstance(data.get("error_cases"), dict):
        ec = data["error_cases"]
        if eff_split in ec and isinstance(ec[eff_split], dict):
            candidate = _unwrap_bucket_dict(ec[eff_split])
        elif any(k in ec for k in _CANONICAL_BUCKETS):
            file_split = data.get("split")
            if eff_split == "all" or file_split in (None, eff_split):
                candidate = _unwrap_bucket_dict(ec)
                if isinstance(data.get("error_case_counts"), dict):
                    total_counts = {
                        k: int(v) for k, v in data["error_case_counts"].items() if isinstance(v, (int, float))
                    }
    if candidate is None and any(k in data for k in _CANONICAL_BUCKETS):
        file_split = data.get("split")
        if eff_split == "all" or file_split in (None, eff_split):
            candidate = _unwrap_bucket_dict(data)

    if not candidate:
        return None

    normalized: dict[str, list[dict]] = {}
    for bname, items in candidate.items():
        cases = [_normalize_case(it, result_map, sample_map) for it in items if isinstance(it, dict)]
        if eff_split != "all":
            if any(c.get("split") for c in cases):
                cases = [c for c in cases if c.get("split") in (None, eff_split)]
        normalized[bname] = cases
        total_counts.setdefault(bname, len(cases))
    return normalized, total_counts


def _load_buckets_via_diagnostics_module(
    rows: list[dict],
    result_map: dict[str, dict],
    sample_map: dict[str, dict],
) -> dict[str, list[dict]] | None:
    try:
        from hackersec.evaluation.realworld import diagnostics as diag_mod
    except Exception:
        return None
    fn = getattr(diag_mod, "error_cases", None)
    if not callable(fn):
        return None
    try:
        sig = py_inspect.signature(fn)
        kwargs = {}
        if "max_per_bucket" in sig.parameters:
            kwargs["max_per_bucket"] = max(len(rows), 1000)
        elif "limit" in sig.parameters:
            kwargs["limit"] = max(len(rows), 1000)
        if "samples" in sig.parameters:
            kwargs["samples"] = sample_map
        res = fn(rows, **kwargs)
    except Exception:
        try:
            res = fn(rows)
        except Exception:
            return None
    unwrapped = _unwrap_bucket_dict(res)
    if not unwrapped:
        return None
    return {
        bname: [_normalize_case(it, result_map, sample_map) for it in items if isinstance(it, dict)]
        for bname, items in unwrapped.items()
    }


def _fmt_val(val) -> str:
    if val is None or val == "":
        return "-"
    if isinstance(val, float):
        return f"{val:.3f}"
    return str(val)


def _format_single_card_lines(c: dict, indent: str = "  ") -> list[str]:
    anchor_str = "-"
    if c.get("target_line") is not None or c.get("code_span"):
        line_part = f"line {c['target_line']}" if c.get("target_line") is not None else "line ?"
        g_part = f" (grounded={c['anchor_grounded']})" if c.get("anchor_grounded") is not None else ""
        span_part = f": {c['code_span']}" if c.get("code_span") else ""
        anchor_str = f"{line_part}{g_part}{span_part}"

    guard_str = "-"
    if c.get("existing_guard") or c.get("why_guard_fails"):
        guard_str = (
            f"existing_guard={c.get('existing_guard') or '-'!r}  |  "
            f"why_guard_fails={c.get('why_guard_fails') or '-'!r}"
        )

    def_meta = []
    if c.get("evidence_grounded") is not None:
        def_meta.append(f"grounded={c['evidence_grounded']}")
    if c.get("evidence_reason"):
        def_meta.append(f"reason={c['evidence_reason']}")
    if c.get("evidence_location"):
        def_meta.append(f"loc={c['evidence_location']}")
    def_suffix = f" ({', '.join(def_meta)})" if def_meta else ""
    def_str = f"{(c.get('defender_evidence') or '-')!r}{def_suffix}" if (c.get("defender_evidence") or def_meta) else "-"

    lines = [
        f"{indent}cwe / fn         : {c.get('cwe')}  |  {c.get('function')}  |  "
        f"kind={c.get('kind') or '-'} (label={_fmt_val(c.get('label'))})  "
        f"pred={_fmt_val(c.get('board_pred'))}  split={c.get('split') or '-'}",
        f"{indent}gate / screen    : gate_origin={c.get('gate_origin') or 'safe'}  |  "
        f"llm_screen_p={_fmt_val(c.get('llm_screen_p'))}  |  "
        f"guard_capped={_fmt_val(c.get('guard_capped'))}",
        f"{indent}anchor           : {anchor_str}",
        f"{indent}guard check      : {guard_str}",
        f"{indent}defender         : {def_str}",
        f"{indent}prosecutor       : prosecutor_raw_path={_fmt_val(c.get('prosecutor_raw_path'))}  |  "
        f"patch_verified={_fmt_val(c.get('patch_verified'))}",
        f"{indent}verdict          : verdict_source={c.get('verdict_source') or '-'}  |  "
        f"p_vulnerable={_fmt_val(c.get('p_vulnerable'))}",
        f"{indent}judge_reasoning  : {(c.get('judge_reasoning') or '-').replace(chr(10), ' ')}",
    ]
    return lines


def _print_card(idx: int, item: dict) -> None:
    if item.get("kind") == "reversed_pair" and isinstance(item.get("vulnerable"), dict) and isinstance(item.get("fixed"), dict):
        print(f"── [{idx}] REVERSED PAIR: {item.get('pair_id')} ({item.get('cwe')} | {item.get('function')}) ──")
        print(f"  [VULNERABLE — missed] {item['vulnerable'].get('sample_id')}")
        for line in _format_single_card_lines(item["vulnerable"], indent="    "):
            print(line)
        print(f"  [FIXED — false positive] {item['fixed'].get('sample_id')}")
        for line in _format_single_card_lines(item["fixed"], indent="    "):
            print(line)
        return

    print(f"── [{idx}] {item.get('sample_id')} ──")
    for line in _format_single_card_lines(item, indent="  "):
        print(line)


def _case_matches_cwe(item: dict, target_cwe: str) -> bool:
    cwe = _norm_cwe(item.get("cwe"))
    if cwe == target_cwe:
        return True
    if isinstance(item.get("vulnerable"), dict):
        return _norm_cwe(item["vulnerable"].get("cwe")) == target_cwe
    return False


def _inspect(
    bucket: str | None = None,
    split_arg: str | None = None,
    cwe: str | None = None,
    limit: int = 10,
    as_json: bool = False,
) -> int:
    results = state.load_results()
    samples = state.load_samples()
    sample_map = {s["sample_id"]: s for s in samples if "sample_id" in s}
    ok_rows = _enriched_ok_rows(results, samples)
    result_map = {r["sample_id"]: r for r in ok_rows if "sample_id" in r}

    diag_path = state.RESULTS_DIR / "diagnostics_latest.json"
    if split_arg is not None:
        eff_split = split_arg
        split_note = ""
    else:
        has_test = any(r.get("split") == "test" for r in ok_rows)
        if has_test or (not ok_rows and diag_path.exists()):
            eff_split = "test"
            split_note = ""
        else:
            eff_split = "all"
            split_note = " (no test samples evaluated yet; showing all)"

    split_rows = ok_rows if eff_split == "all" else [r for r in ok_rows if r.get("split") == eff_split]
    target_cwe = _norm_cwe(cwe) if cwe else None

    # Direct CWE mode (no bucket specified): filter results.jsonl directly.
    if target_cwe and not bucket:
        matched = [
            _normalize_case(r, result_map, sample_map)
            for r in split_rows
            if _norm_cwe(r.get("cwe")) == target_cwe
        ]
        # Prioritize misclassified cases first, then vulnerable before fixed.
        matched.sort(
            key=lambda c: (
                int(c.get("board_pred") == c.get("label")),
                -(c.get("label") or 0),
                c.get("sample_id") or "",
            )
        )
        shown = matched[:limit] if limit and limit > 0 else matched
        if as_json:
            print(json.dumps({
                "mode": "cwe",
                "cwe": target_cwe,
                "split": eff_split,
                "source": "results.jsonl",
                "total": len(matched),
                "shown": len(shown),
                "cases": shown,
            }, indent=2, ensure_ascii=False))
            return 0
        print(f"Inspecting CWE={target_cwe}  split={eff_split}{split_note}  (showing {len(shown)}/{len(matched)} from results.jsonl)")
        if not shown:
            print("  (no matching samples)")
            return 0
        for i, item in enumerate(shown, start=1):
            print()
            _print_card(i, item)
        return 0

    # Bucket mode or overview mode: prefer diagnostics_latest.json, then diagnostics.error_cases, then fallback.
    buckets = None
    bucket_totals: dict[str, int] = {}
    source = "results.jsonl (computed live)"
    if diag_path.exists():
        loaded = _load_buckets_from_diagnostics_json(diag_path, eff_split, result_map, sample_map)
        if loaded is not None:
            buckets, bucket_totals = loaded
            source = str(diag_path.name)
    if buckets is None:
        buckets = _load_buckets_via_diagnostics_module(split_rows, result_map, sample_map)
        if buckets is not None:
            source = "diagnostics.error_cases(results.jsonl)"
    if buckets is None:
        buckets = _compute_fallback_buckets(split_rows, result_map, sample_map)

    # Ensure canonical bucket order first, followed by any extra buckets from diagnostics.
    ordered_names = [b for b in _CANONICAL_BUCKETS if b in buckets] + sorted(
        k for k in buckets if k not in _BUCKET_DESCRIPTIONS
    )

    if not bucket:
        summary_counts = {name: bucket_totals.get(name, len(buckets[name])) for name in ordered_names}
        if as_json:
            print(json.dumps({
                "mode": "summary",
                "split": eff_split,
                "source": source,
                "samples_evaluated": len(split_rows),
                "buckets": summary_counts,
            }, indent=2, ensure_ascii=False))
            return 0
        print(f"Error-analysis buckets (split={eff_split}{split_note}, source={source}, n={len(split_rows)}):")
        for name in ordered_names:
            desc = _BUCKET_DESCRIPTIONS.get(name, "")
            suffix = f"  ({desc})" if desc else ""
            cnt = summary_counts[name]
            print(f"  {name:<28}: {cnt:>4}{suffix}")
        example_bucket = next((n for n in ordered_names if summary_counts[n]), "track2_killed_tps")
        print("\nInspect a bucket with:")
        print(f"  python -m hackersec.evaluation.realworld inspect --bucket {example_bucket} --split {eff_split} --limit 10")
        print("Or filter directly by CWE:")
        print(f"  python -m hackersec.evaluation.realworld inspect --cwe CWE-863 --split {eff_split} --limit 10")
        return 0

    if bucket not in buckets:
        print(f"Unknown bucket {bucket!r}. Available buckets: {', '.join(ordered_names)}", file=sys.stderr)
        return 1

    cases = buckets[bucket]
    if target_cwe:
        cases = [c for c in cases if _case_matches_cwe(c, target_cwe)]
    shown = cases[:limit] if limit and limit > 0 else cases
    total_available = len(cases) if target_cwe else bucket_totals.get(bucket, len(cases))

    if as_json:
        print(json.dumps({
            "mode": "bucket",
            "bucket": bucket,
            "cwe": target_cwe,
            "split": eff_split,
            "source": source,
            "total": total_available,
            "shown": len(shown),
            "cases": shown,
        }, indent=2, ensure_ascii=False))
        return 0

    cwe_part = f"  cwe={target_cwe}" if target_cwe else ""
    print(f"Bucket: {bucket}{cwe_part}  split={eff_split}{split_note}  source={source}  (showing {len(shown)}/{total_available})")
    if not shown:
        print("  (no matching cases)")
        return 0
    for i, item in enumerate(shown, start=1):
        print()
        _print_card(i, item)
    return 0


def _check(wait: int) -> int:
    """Exit 0 only if every board model generates on GPU at a usable speed on
    every Ollama server, and every Joern server answers queries. Retries for
    up to `wait` seconds."""
    from concurrent.futures import ThreadPoolExecutor

    from hackersec.analysis.joern.client import JoernClient
    from hackersec.analysis.llm.client import MODEL_ATTACKER, MODEL_DEFENDER, MODEL_JUDGE, OllamaClient
    from hackersec.evaluation.realworld.runner import (
        BASELINES, MIN_TOKENS_PER_SEC, REQUIRE_GPU, USE_CPG, WORKERS, joern_urls, ollama_urls,
    )

    models = sorted({MODEL_ATTACKER, MODEL_DEFENDER, MODEL_JUDGE})
    clients = [OllamaClient(u) for u in ollama_urls()]
    joerns = [JoernClient(u) for u in joern_urls()] if USE_CPG else []
    print(f"{WORKERS} workers over {len(clients)} Ollama and {len(joerns)} Joern server(s); "
          f"baselines {', '.join(sorted(BASELINES)) or 'off'}")

    def ollama_health(client):
        return client, [(m, client.health(m, min_tokens_per_sec=MIN_TOKENS_PER_SEC, require_gpu=REQUIRE_GPU))
                        for m in models]

    deadline = time.time() + wait
    while True:
        problems = []
        with ThreadPoolExecutor(max_workers=len(clients)) as pool:
            checked = list(pool.map(ollama_health, clients))
        for client, results in checked:
            for model, h in results:
                gpu = "?" if h["gpu_fraction"] is None else f"{100 * h['gpu_fraction']:.0f}%"
                print(f"ollama {client.base_url} {model}: {'OK' if h['ok'] else 'NOT OK'}  "
                      f"tokens/s={h['tokens_per_sec']}  on GPU={gpu}"
                      f"{'  (' + h['reason'] + ')' if h['reason'] else ''}")
                if not h["ok"]:
                    problems.append(f"{client.base_url} {model}: {h['reason']}")
        for joern in joerns:
            joern_ok = joern.ready()
            print(f"joern {joern.base_url}: {'OK' if joern_ok else 'NOT READY'}")
            if not joern_ok:
                problems.append(f"joern {joern.base_url} not ready")
        if not problems:
            return 0
        if time.time() >= deadline:
            print("CHECK FAILED: " + "; ".join(problems))
            return 1
        print(f"retrying in 20s (up to {int(deadline - time.time())}s more)")
        time.sleep(20)


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m hackersec.evaluation.realworld")
    sub = parser.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="download datasets + offline assets (needs internet)")
    b.add_argument("--datasets", default=os.getenv("REALWORLD_DATASETS", "cvefixes,vudenc,reposvul"),
                   help="comma-separated: cvefixes, vudenc, reposvul")
    b.add_argument("--target-cvefixes", type=int, default=None, help="function pairs (default 500)")
    b.add_argument("--target-vudenc", type=int, default=None, help="function pairs (default 250)")
    b.add_argument("--target-reposvul", type=int, default=None, help="function pairs (default 1000)")

    r = sub.add_parser("run", help="evaluate every sample with the full pipeline (offline)")
    r.add_argument("--retry-failed", action="store_true", help="re-run samples that failed")
    r.add_argument("--limit", type=int, default=None, help="only the first N pairs (smoke test)")

    sub.add_parser("report", help="write report_latest.{json,md} from the checkpoints")

    s = sub.add_parser("status", help="print progress and live Track 1 / Track 2 metrics")
    s.add_argument("--detailed", action="store_true",
                   help="also show verdict_source and prosecutor_raw_path / patch_verified counts per track")

    ins = sub.add_parser("inspect", help="inspect concrete failure cases from diagnostics or results.jsonl")
    ins.add_argument("--bucket", default=None, help="named error bucket (omit to list available bucket counts)")
    ins.add_argument("--split", choices=("test", "dev", "all"), default=None,
                     help="evaluation split to inspect (default: test if present, else all)")
    ins.add_argument("--cwe", default=None, help="filter cases by CWE ID (e.g. CWE-863)")
    ins.add_argument("--limit", type=int, default=10, help="maximum cases to display (default: 10)")
    ins.add_argument("--json", dest="as_json", action="store_true", help="emit JSON output")

    c = sub.add_parser("check", help="verify Ollama runs on GPU at a usable speed and Joern is up")
    c.add_argument("--wait", type=int, default=0, help="keep retrying for this many seconds")
    args = parser.parse_args()

    if args.cmd == "status":
        return _status(detailed=args.detailed)
    if args.cmd == "inspect":
        return _inspect(
            bucket=args.bucket,
            split_arg=args.split,
            cwe=args.cwe,
            limit=args.limit,
            as_json=args.as_json,
        )
    if args.cmd == "check":
        return _check(args.wait)

    _logging()
    if args.cmd == "build":
        from hackersec.evaluation.realworld.build import build_all

        targets = {}
        if args.target_cvefixes is not None:
            targets["cvefixes"] = args.target_cvefixes
        if args.target_vudenc is not None:
            targets["vudenc"] = args.target_vudenc
        if args.target_reposvul is not None:
            targets["reposvul"] = args.target_reposvul
        build_all([d.strip() for d in args.datasets.split(",") if d.strip()], targets)
    elif args.cmd == "run":
        from hackersec.evaluation.realworld.runner import run_evaluation

        run_evaluation(retry_failed=args.retry_failed, limit=args.limit)
    elif args.cmd == "report":
        from hackersec.evaluation.realworld.report import build_report

        report = build_report()
        print(report["markdown"])
        print(f"\nWritten: {state.RESULTS_DIR / 'report_latest.json'}")
        diag_path = state.RESULTS_DIR / "diagnostics_latest.json"
        if diag_path.exists():
            print(f"Written: {diag_path}")
        print(json.dumps(report["coverage"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
