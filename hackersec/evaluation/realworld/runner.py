"""
Run the SAST-gated pipeline over every sample, fully offline.

Per sample:
  1. Semgrep + Bandit + CodeQL on the whole file (cached; batched before the
     loop), keeping findings inside the target function. These three are the
     static gate. The AST sink scanner is cached with them but only enriches.
  2. Comparison baselines (REALWORLD_BASELINES): the same model, one prompt,
     no static findings — the function alone, and the function plus the same
     context the board sees (same-file callers and callees, cross-file 1-hop
     callees from companion files, callers in other files, framework entry
     point). Kept decoupled from Track 2 so baseline comparisons stay clean.
  3. Dedicated Soft LLM Screen (when REALWORLD_LLM_SCREEN=1): runs ONLY on
     SAST-negative functions (0 calls on SAST hits), specializes in SAST blind
     spots with an inline 2-step Guard Check, and outputs a grounded Pseudo-SAST
     anchor (line + code span + untrusted input + CWE lookup hint). Functions
     at or above REALWORLD_LLM_SCREEN_THRESHOLD (default 0.40) escalate to
     Track 2.
  4. For every Board candidate (flagged by the static gate or the Soft LLM
     Screen): AST sink leads and the grounded Pseudo-SAST anchor are merged in,
     then one Joern session runs backward taint slicing on those anchored lines.
     Functions neither flagged skip Joern.
  5. RAG definitions for those findings (using KB-verified CWE hints).
  6. One board debate for union-gated candidates: Track 1 (SAST) or Track 2
     (Soft LLM Screen). Functions failing both gates are SAFE (0 board tokens).
Fusion and calibrated thresholds are fitted on the dev split at report time.

Several workers run in parallel (REALWORLD_WORKERS), spread round-robin over
the Ollama servers in OLLAMA_BASE_URLS and the Joern servers in
JOERN_BASE_URLS. A Joern server holds one active project, so each is used by
one worker at a time. One checkpoint line is fsync'd per sample and finished
samples are skipped on restart. A worker pauses, instead of recording
failures, while its Ollama is down or on CPU, while its Joern is down, or
while the disk is nearly full.
"""

import copy
import hashlib
import logging
import os
import queue
import shutil
import signal
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path

from hackersec.evaluation.realworld import enrich_stage, llm_screen, sast_cache, split, state
from hackersec.evaluation.realworld.gitfetch import TREE_MODE, version_root_of

logger = logging.getLogger(__name__)

PIPELINE_VERSION = "v12-track2-screen-board"
MIN_FREE_GB = float(os.getenv("REALWORLD_MIN_FREE_GB", "5"))
USE_CPG = os.getenv("REALWORLD_USE_CPG", "1") not in ("0", "false", "False")
# function = whole function, no findings; context = that plus the board's context.
# "0" records neither. Decoupled from the SAST-negative Soft LLM Screen so
# comparison baselines stay uncontaminated and can be toggled off independently.
_BASELINE_RAW = os.getenv("REALWORLD_BASELINES", "function,context").strip().lower()
BASELINES = set() if _BASELINE_RAW in ("", "0", "false", "off") else {p.strip() for p in _BASELINE_RAW.split(",") if p.strip()}
REQUIRE_GPU = os.getenv("REALWORLD_REQUIRE_GPU", "1") not in ("0", "false", "False")
MIN_TOKENS_PER_SEC = float(os.getenv("REALWORLD_MIN_TOKENS_PER_SEC", "3"))
# Ollama can reload a model onto CPU mid-run (e.g. after another user's job
# takes the GPU), so health is re-checked periodically, not only at start.
HEALTH_EVERY_SEC = float(os.getenv("REALWORLD_HEALTH_EVERY_SEC", "900"))
WORKERS = max(1, int(os.getenv("REALWORLD_WORKERS", "1")))
LLM_ATTEMPTS = 3
CPG_ATTEMPTS = 3
# Samples recorded while Joern was failing have no taint evidence; redo them
# on the next start instead of reporting them as normal results.
REDO_CPG_FAILED = os.getenv("REALWORLD_REDO_CPG_FAILED", "1") not in ("0", "false", "False")
_stop = False


class Stopped(Exception):
    pass


def _on_sigterm(signum, frame):
    global _stop
    _stop = True
    logger.warning("Stop requested — finishing the samples in flight, then exiting")


def _sleep(seconds: float) -> None:
    end = time.time() + seconds
    while time.time() < end:
        if _stop:
            raise Stopped()
        time.sleep(min(1.0, end - time.time()))


def _urls(name: str, single: str, default: str) -> list[str]:
    raw = os.getenv(name) or os.getenv(single) or default
    return [u.strip().rstrip("/") for u in raw.split(",") if u.strip()]


def ollama_urls() -> list[str]:
    return _urls("OLLAMA_BASE_URLS", "OLLAMA_BASE_URL", "http://localhost:11434")


def joern_urls() -> list[str]:
    return _urls("JOERN_BASE_URLS", "JOERN_BASE_URL", "http://localhost:9000")


# ── Waiting on dependencies ─────────────────────────────────────────────────

def _wait_for_disk() -> None:
    delay = 60
    while shutil.disk_usage(state.ROOT).free / 1e9 < MIN_FREE_GB:
        free = shutil.disk_usage(state.ROOT).free / 1e9
        logger.error(f"Only {free:.1f} GB free (< {MIN_FREE_GB} GB). Paused — free disk space to continue.")
        state.update_status(waiting_for="disk_space", free_gb=round(free, 1))
        _sleep(delay)
        delay = min(delay * 2, 600)
    state.update_status(waiting_for=None)


def _wait_for_ollama(client, model: str) -> None:
    delay = 15
    started = time.time()
    while True:
        health = client.health(model, min_tokens_per_sec=MIN_TOKENS_PER_SEC, require_gpu=REQUIRE_GPU)
        if health["ok"]:
            if time.time() - started > 1:
                logger.info(f"Ollama at {client.base_url} usable again for {model}")
            state.update_status(
                waiting_for=None,
                waiting_context=None,
                llm_tokens_per_sec=health["tokens_per_sec"],
                llm_gpu_fraction=health["gpu_fraction"],
            )
            return
        waited = int(time.time() - started)
        logger.warning(f"Ollama at {client.base_url} not usable for {model}: {health['reason']}; waited {waited}s")
        state.update_status(waiting_for="ollama", waiting_context=f"{client.base_url}: {health['reason']}",
                            waited_seconds=waited)
        _sleep(delay)
        delay = min(delay * 2, 300)


def _wait_for_joern(client) -> None:
    delay = 15
    started = time.time()
    while not client.ready():
        waited = int(time.time() - started)
        logger.warning(f"Joern at {client.base_url} not answering queries; waited {waited}s")
        state.update_status(waiting_for="joern", waiting_context=f"{client.base_url} not ready", waited_seconds=waited)
        _sleep(delay)
        delay = min(delay * 2, 300)
    state.update_status(waiting_for=None, waiting_context=None)


# ── Per-sample helpers ──────────────────────────────────────────────────────

def _in_function(f, sample: dict) -> bool:
    return f.line_start <= sample["line_end"] and (f.line_end or f.line_start) >= sample["line_start"]


def _finding_summary(f) -> dict:
    from hackersec.analysis.dedup import has_tool

    cpg = f.cpg_context or {}
    taint_paths = cpg.get("taint_paths") or []
    return {
        "rule_id": f.rule_id,
        "tool": f.tool,
        "also_bandit": has_tool(f, "bandit") and f.tool != "bandit",
        "also_ast": has_tool(f, "ast_sink") and f.tool != "ast_sink",
        "also_codeql": has_tool(f, "codeql") and f.tool != "codeql",
        "severity": f.severity,
        "line": f.line_start,
        "cwe_ids": f.cwe_ids,
        "cpg_status": cpg.get("cpg_status"),
        "taint_paths": len(taint_paths),
        "unfiltered_flows": cpg.get("unfiltered_flows", len(cpg.get("unfiltered_taint_paths") or [])),
        "sanitized_flows": cpg.get("sanitized_flows", len(cpg.get("sanitized_taint_paths") or [])),
        "rag_hits": len(f.rag_docs or []),
    }


def _board_summary(res: dict) -> dict:
    attacker, defender = res.get("attacker") or {}, res.get("defender") or {}
    rebuttal = res.get("prosecutor_rebuttal") or {}
    evidence = res.get("evidence_check") or {}
    votes = res.get("votes") or []
    valid = [v for v in votes if v.get("status") == "success"]
    first = valid[0] if valid else {}
    judge_pred = int(sum(v.get("verdict") == "VULNERABLE" for v in valid) / len(valid) >= 0.5) if valid else 1
    return {
        "valid_votes": res.get("valid_votes"),
        "votes": [
            {"verdict": v.get("verdict"), "confidence": v.get("confidence"), "p_vulnerable": v.get("p_vulnerable")}
            for v in votes
        ],
        "judge_pred": judge_pred,
        "verdict_source": res.get("verdict_source"),
        "gate_origin": res.get("gate_origin") or res.get("board_track"),
        "board_track": res.get("board_track") or res.get("gate_origin"),
        "attacker_confidence": attacker.get("exploitability_confidence"),
        "attacker_status": attacker.get("status"),
        "attacker_finding_ids": attacker.get("finding_ids"),
        "attacker_claim": (attacker.get("vulnerability") or "")[:300],
        "attacker_target_line": attacker.get("target_line"),
        "attacker_untrusted_input": (attacker.get("untrusted_input") or "")[:120],
        "defender_safety": defender.get("safety_confidence"),
        "defender_status": defender.get("status"),
        "defender_evidence": (defender.get("sanitization_evidence") or "")[:240],
        "defender_matched_span": (evidence.get("matched_span") or "")[:120],
        "defender_rebuttal": (defender.get("rebuttal") or "")[:300],
        "prosecutor_status": rebuttal.get("status"),
        "prosecutor_raw_path": rebuttal.get("raw_path"),
        "prosecutor_patch_verified": rebuttal.get("patch_verified"),
        "prosecutor_input_parameter": (rebuttal.get("input_parameter") or "")[:120],
        "prosecutor_state_line": (rebuttal.get("state_line") or "")[:240],
        "prosecutor_rebuttal": (rebuttal.get("rebuttal") or "")[:400],
        "evidence_grounded": evidence.get("grounded"),
        "evidence_reason": evidence.get("reason"),
        "evidence_location": evidence.get("location", "function") if evidence.get("grounded") else None,
        "code_truncated": res.get("code_truncated"),
        "context_overflow": res.get("context_overflow"),
        "max_prompt_tokens": res.get("max_prompt_tokens"),
        "judge_reasoning": (first.get("reasoning") or "")[:400],
    }


def _context(sample: dict, source: str, start: int, end: int) -> tuple[str, dict]:
    """Prompt context shared by the board, Track 2 screen, and context baseline,
    plus a summary of what it contains."""
    from hackersec.analysis.llm import repo_context
    from hackersec.analysis.llm.context import function_context
    from hackersec.evaluation.realworld import repo_snapshot

    same_file = function_context(source, start, end)
    if not repo_snapshot.ENABLED:
        return same_file, {"status": "disabled"}
    rec = repo_snapshot.lookup(sample["sample_id"])
    if rec and rec.get("status") == "ok":
        entry, callers = rec.get("entry_point"), rec
    else:
        entry, callers = repo_context.entry_point(source, start, end), None
    root = version_root_of(sample["file"]) if TREE_MODE else None
    callees = (
        repo_context.find_callees(root, sample.get("path") or "", source, start, end)
        if root is not None and sample.get("path")
        else []
    )
    info = {
        "status": rec.get("status") if rec else "missing",
        "call_sites": (callers or {}).get("call_sites"),
        "caller_files": (callers or {}).get("caller_files"),
        "cross_file_callees": len(callees),
        "callee_names": [f"{c['path']}:{c['name']}" for c in callees],
        "entry_point": (entry or {}).get("kind"),
    }
    text = "\n".join(p for p in (same_file, repo_context.render(entry, callers, callees=callees)) if p)
    return text, info


def _debate_fields(res: dict | None, pred: str, override: str, p: str, share: str, board: str) -> dict:
    """Record fields for one debate, under the given key names; `res` None
    means there was nothing to debate (predicted safe)."""
    if res is None:
        return {pred: 0, override: 0, p: None, share: None}
    grounded = bool((res.get("evidence_check") or {}).get("grounded"))
    return {
        # Majority of the Judge votes; the evidence check is only a signal.
        pred: res["prediction"],
        # Ablation: the citation rule as an override (a SAFE majority whose
        # sanitizer quote is not in the code is kept as vulnerable).
        override: int(res["prediction"] == 1 or not grounded),
        p: res.get("p_vulnerable"),
        share: res.get("vote_share"),
        board: _board_summary(res),
    }


class Shared:
    """Resources every worker uses: the RAG store and the Joern servers."""

    def __init__(self, tau_recall: float | None = None, llm_context_scores: dict | None = None):
        self.rag = None
        self.rag_lock = threading.Lock()
        self.valid_cwes: set[str] | None = None
        # Soft LLM Screen threshold (DEV-tuned under rule=tau) and optional cached baseline scores.
        self.tau_recall = tau_recall
        self.llm_context_scores = llm_context_scores or {}
        try:
            from hackersec.analysis.rag import LocalRAGStore

            self.rag = LocalRAGStore()
            if self.rag.index.ntotal == 0:
                logger.warning("RAG index is empty — findings will get no retrieved context")
            elif self.rag.metadata:
                cwes = {
                    str(d.get("id") or "").upper()
                    for d in self.rag.metadata
                    if str(d.get("id") or "").upper().startswith("CWE-")
                }
                self.valid_cwes = cwes or None
        except Exception as e:
            logger.error(f"RAG store unavailable, continuing without it: {e}")

        self.joern = []
        if USE_CPG:
            from hackersec.analysis.joern.client import JoernClient

            self.joern = [(JoernClient(u), threading.Lock()) for u in joern_urls()]


class Evaluator:
    def __init__(self, index: int, shared: Shared):
        from hackersec.analysis.llm.board import AdversarialBoard
        from hackersec.analysis.llm.client import (
            MODEL_ATTACKER, MODEL_DEFENDER, MODEL_JUDGE, OllamaClient,
        )

        urls = ollama_urls()
        self.client = OllamaClient(urls[index % len(urls)])
        self.model_judge = MODEL_JUDGE
        self.models = sorted({MODEL_ATTACKER, MODEL_DEFENDER, MODEL_JUDGE})
        self.board = AdversarialBoard(client=self.client, mode="board")
        self.index = index
        self.shared = shared
        self.joern, self.joern_lock = shared.joern[index % len(shared.joern)] if shared.joern else (None, None)
        self._checked_at = 0.0

    def wait_ready(self) -> None:
        for m in self.models:
            _wait_for_ollama(self.client, m)
        if self.joern is not None:
            _wait_for_joern(self.joern)
        self._checked_at = time.time()

    def maybe_recheck(self) -> None:
        if time.time() - self._checked_at > HEALTH_EVERY_SEC:
            self.wait_ready()

    def _llm(self, call) -> dict:
        res = {}
        for _ in range(LLM_ATTEMPTS):
            res = call()
            if res.get("llm_status") == "success":
                return res
            logger.warning(f"LLM call failed ({res.get('error')}); waiting for Ollama")
            self.wait_ready()
        return res

    def _cpg(self, sample: dict, findings: list, extra, method_line: int | None = None) -> str:
        from hackersec.analysis.enrich import enrich_with_cpg

        # Per-worker project names: two workers may analyse the same file on
        # two Joern servers that share the workspace volume.
        job = f"rw{self.index}_" + hashlib.sha1(sample["file"].encode()).hexdigest()[:12]
        with self.joern_lock:
            for attempt in range(CPG_ATTEMPTS):
                if attempt:
                    # A failed import is nearly always the server (down, or
                    # still busy with a query the client gave up on), so wait
                    # until it answers again and redo this sample's CPG step.
                    _wait_for_joern(self.joern)
                    for f in findings:
                        f.cpg_context = None
                status = enrich_with_cpg(
                    findings, Path(sample["file"]), job_id=job, client=self.joern, extra=extra,
                    method_line=method_line, root=version_root_of(sample["file"]) if TREE_MODE else None,
                )
                if status != "failed":
                    break
                logger.warning(f"CPG import failed for {sample['sample_id']} on {self.joern.base_url} "
                               f"(attempt {attempt + 1}/{CPG_ATTEMPTS})")
        return status

    def _baseline(self, name: str, code: str, start: int, context: str) -> dict | None:
        """One no-SAST review. None means Ollama kept failing."""
        from hackersec.analysis.llm.baseline import review
        from hackersec.analysis.llm.function_prompter import MIN_CODE_CHARS, code_budget, fit_function_code

        budget = max(MIN_CODE_CHARS, code_budget(self.client.num_ctx) - len(context))
        code_text, _ = fit_function_code(code, start, [], budget)
        res = self._llm(lambda: review(self.client, self.model_judge, name, code_text, context))
        return res if res.get("llm_status") == "success" else None

    def _screen(self, name: str, code: str, start: int, end: int, context: str) -> dict | None:
        """One SAST-negative Track 2 screen call. None means Ollama kept failing."""
        from hackersec.analysis.llm.function_prompter import MIN_CODE_CHARS, code_budget, fit_function_code
        from hackersec.analysis.llm.screen import screen_function

        budget = max(MIN_CODE_CHARS, code_budget(self.client.num_ctx) - len(context))
        code_text, _ = fit_function_code(code, start, [], budget)
        res = self._llm(
            lambda: screen_function(self.client, self.model_judge, name, code_text, code, start, end, context)
        )
        return res if res.get("llm_status") == "success" else None

    def evaluate(self, sample: dict, meta: dict) -> dict:
        from hackersec.analysis.dedup import has_tool
        from hackersec.analysis.enrich import enrich_with_rag

        started = time.time()
        record = {
            "sample_id": sample["sample_id"],
            "pair_id": sample["pair_id"],
            "dataset": sample["dataset"],
            "label": sample["label"],
            "kind": sample["kind"],
            "cwe": sample["cwe"],
            "function": sample.get("function"),
            "path": sample.get("path"),
            "split": meta.get("split"),
            "clean": meta.get("clean"),
            "pipeline": PIPELINE_VERSION,
        }

        if not Path(sample["file"]).exists():
            return {**record, "status": "file_missing", "seconds": 0}

        with open(sample["file"], "r", encoding="utf-8", errors="replace") as fh:
            source = fh.read()
        start, end = sample["line_start"], sample["line_end"]
        record["n_lines"] = max(0, int(end) - int(start) + 1)
        code = "\n".join(source.splitlines()[start - 1 : end])

        stage_seconds = {
            "context": 0.0,
            "baselines": 0.0,
            "screen": 0.0,
            "cpg": 0.0,
            "rag": 0.0,
            "board": 0.0,
        }

        # The gate is Semgrep + Bandit + CodeQL. AST sink findings are kept apart
        # and only enrich a function something else already flagged.
        gate_all, ast_all, sast_status = sast_cache.split_findings_for(sample["file"])
        sast = [copy.deepcopy(f) for f in gate_all if _in_function(f, sample)]
        ast_leads = [copy.deepcopy(f) for f in ast_all if _in_function(f, sample)]
        record.update(
            file_findings=len(gate_all), n_findings=len(sast), n_ast_findings=len(ast_leads),
            sast_status=sast_status,
            sast_pred=int(bool(sast)),
            semgrep_pred=int(any(has_tool(f, "semgrep") for f in sast)),
            bandit_pred=int(any(has_tool(f, "bandit") for f in sast)),
            ast_pred=int(bool(ast_leads)),
            codeql_pred=int(any(has_tool(f, "codeql") for f in sast)),
        )

        # Context for the board, the SAST-negative screen, and the context baseline.
        need_context = bool(sast) or "context" in BASELINES or llm_screen.ENABLED
        t0 = time.perf_counter()
        context, repo_info = _context(sample, source, start, end) if need_context else ("", None)
        if need_context:
            stage_seconds["context"] = round(time.perf_counter() - t0, 2)
        record["repo_context"] = repo_info

        # ── Baselines: same model, no static findings (comparison only) ─────
        tokens = {
            "board": {"prompt": 0, "completion": 0, "calls": 0},
            "screen": {"prompt": 0, "completion": 0, "calls": 0},
        }
        if BASELINES:
            t0 = time.perf_counter()
            for mode, ctx in (("function", ""), ("context", context)):
                if mode not in BASELINES:
                    continue
                key = "llm_only" if mode == "function" else "llm_context"
                cached_p = self.shared.llm_context_scores.get(sample["sample_id"]) if key == "llm_context" else None
                requery = os.getenv("REALWORLD_LLM_SCREEN_REQUERY", "0") in ("1", "true", "True")
                if key == "llm_context" and cached_p is not None and not requery:
                    record[f"{key}_pred"] = int(float(cached_p) >= 0.5)
                    record[f"{key}_p"] = float(cached_p)
                    record[key] = {
                        "status": "reused",
                        "verdict": "VULNERABLE" if record[f"{key}_pred"] else "NOT_VULNERABLE",
                    }
                    tokens[key] = {"prompt": 0, "completion": 0, "calls": 0}
                    continue
                reviewed = self._baseline(sample["function"], code, start, ctx)
                if reviewed is None:
                    stage_seconds["baselines"] = round(time.perf_counter() - t0, 2)
                    return {**record, "stage_seconds": stage_seconds, "status": "llm_failed",
                            "error": f"{key} baseline failed",
                            "seconds": round(time.time() - started, 1)}
                record[f"{key}_pred"] = reviewed["prediction"]
                record[f"{key}_p"] = reviewed.get("p_vulnerable")
                record[key] = {"status": reviewed.get("status"), "verdict": reviewed.get("verdict"),
                               "reasoning": reviewed.get("reasoning")}
                tokens[key] = reviewed.get("tokens") or {"prompt": 0, "completion": 0, "calls": 1}
            stage_seconds["baselines"] = round(time.perf_counter() - t0, 2)

        # ── Dedicated Track 2 Soft LLM Screen: SAST-negative functions ONLY ─
        screen_anchor = None
        screen_p = None
        screen_flag = None
        if llm_screen.ENABLED and not sast:
            t0 = time.perf_counter()
            screened = self._screen(sample["function"], code, start, end, context)
            stage_seconds["screen"] = round(time.perf_counter() - t0, 2)
            if screened is None:
                return {**record, "stage_seconds": stage_seconds, "status": "llm_failed",
                        "error": "llm_screen failed",
                        "seconds": round(time.time() - started, 1)}
            screen_anchor = screened
            screen_p = screened.get("p_vulnerable")
            screen_flag = screened.get("prediction")
            record["llm_screen_p"] = screen_p
            record["llm_screen_verdict_pred"] = screen_flag
            record["llm_screen"] = {
                "status": screened.get("status"),
                "verdict": screened.get("verdict"),
                "p_vulnerable": screen_p,
                "target_line": screened.get("target_line"),
                "code_span": screened.get("code_span"),
                "untrusted_input": screened.get("untrusted_input"),
                "suspected_cwe": screened.get("suspected_cwe"),
                "risky_operation": screened.get("risky_operation"),
                "existing_guard": screened.get("existing_guard"),
                "why_guard_fails": screened.get("why_guard_fails"),
                "anchor_grounded": screened.get("anchor_grounded"),
                "guard_capped": screened.get("guard_capped"),
                "reasoning": screened.get("reasoning"),
            }
            tokens["screen"] = screened.get("tokens") or {"prompt": 0, "completion": 0, "calls": 1}
        else:
            record["llm_screen_p"] = None
            record["llm_screen"] = {"status": "skipped_sast" if sast else "disabled"}

        # Soft LLM Screen ∪ SAST → Board; failing both = SAFE (0 board tokens).
        origin = llm_screen.gate_origin(
            bool(sast), screen_flag, screen_p, self.shared.tau_recall
        )
        record["tau_recall"] = self.shared.tau_recall
        record["llm_screen_threshold"] = llm_screen.THRESHOLD if llm_screen.RULE == "threshold" else None
        record["gate_origin"] = origin
        record["board_candidate"] = int(origin is not None)
        record["llm_screen_pred"] = int(origin == "llm_screen")

        # ── Enrichment: Pseudo-SAST anchor + AST leads -> Joern taint -> RAG ─
        # Runs for every Board candidate (Track 1 SAST or Track 2 Screen).
        suspicion = ((screen_anchor or {}).get("reasoning") or "").strip()
        suspicion = suspicion.split(". ")[0][:240] if suspicion else None
        active = enrich_stage.active_findings(
            origin, sast, ast_leads, sample, suspicion,
            anchor=screen_anchor, valid_cwes=self.shared.valid_cwes,
        )
        record["n_active_findings"] = len(active)
        record["cpg_status"] = "skipped"
        if self.joern is not None and active:
            t0 = time.perf_counter()
            record["cpg_status"] = self._cpg(sample, active, None, method_line=start)
            stage_seconds["cpg"] = round(time.perf_counter() - t0, 2)
        if self.shared.rag is not None and active:
            t0 = time.perf_counter()
            with self.shared.rag_lock:
                enrich_with_rag(active, job_id="realworld", rag=self.shared.rag)
            stage_seconds["rag"] = round(time.perf_counter() - t0, 2)

        # ── Shipped system: Board on union-gated candidates only ────────────
        res = None
        if origin is not None:
            t0 = time.perf_counter()
            res = self._llm(lambda: self.board.deliberate_function(
                sample["function"], code, start, active, context=context, gate_origin=origin,
                suspicion=suspicion, screen_p=screen_p, screen_anchor=screen_anchor,
            ))
            stage_seconds["board"] = round(time.perf_counter() - t0, 2)
            if res.get("llm_status") != "success":
                return {**record, "stage_seconds": stage_seconds, "status": "llm_failed",
                        "error": str(res.get("error"))[:300],
                        "seconds": round(time.time() - started, 1)}
            tokens["board"] = res.get("tokens") or tokens["board"]
        record.update(_debate_fields(res, "board_pred", "board_override_pred", "p_vulnerable", "vote_share", "board"))
        record["findings"] = [_finding_summary(f) for f in active]
        record["context_chars"] = len(context)
        record["tokens"] = tokens
        record["stage_seconds"] = stage_seconds

        record.update({
            "status": "ok",
            "seconds": round(time.time() - started, 1),
            "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        })
        return record


def _interleaved(samples: list[dict]) -> list[dict]:
    """Keep each pair together and alternate datasets, so a partial run still
    yields complete pairs from every dataset."""
    by_dataset: dict[str, list[list[dict]]] = {}
    index: dict[str, list[dict]] = {}
    for s in samples:
        if s["pair_id"] not in index:
            index[s["pair_id"]] = []
            by_dataset.setdefault(s["dataset"], []).append(index[s["pair_id"]])
        index[s["pair_id"]].append(s)
    queues = list(by_dataset.values())
    order = []
    while any(queues):
        for q in queues:
            if q:
                order.extend(sorted(q.pop(0), key=lambda s: s["kind"] != "vulnerable"))
    return order


_STAGE_KEYS = ("context", "baselines", "screen", "cpg", "rag", "board")


def _live_metrics(records: dict[str, dict]) -> dict:
    """Rolling diagnostic counters over all completed (`status == 'ok'`) records,
    including prior checkpoints loaded on restart."""
    ok_recs = [r for r in records.values() if r.get("status") == "ok"]
    screened_recs = [
        r for r in ok_recs
        if (r.get("llm_screen") or {}).get("status") in ("success", "failed_parsing")
    ]
    t1_recs = [r for r in ok_recs if r.get("gate_origin") == "sast"]
    t2_recs = [r for r in ok_recs if r.get("gate_origin") == "llm_screen"]

    def _cm(recs: list[dict]) -> tuple[int, int, int, int]:
        tp = fp = fn = tn = 0
        for r in recs:
            p, y = r.get("board_pred"), r.get("label")
            if p == 1 and y == 1:
                tp += 1
            elif p == 1 and y == 0:
                fp += 1
            elif p == 0 and y == 1:
                fn += 1
            elif p == 0 and y == 0:
                tn += 1
        return tp, fp, fn, tn

    t1_tp, t1_fp, t1_fn, t1_tn = _cm(t1_recs)
    t2_tp, t2_fp, t2_fn, t2_tn = _cm(t2_recs)

    total_tokens = 0
    for r in ok_recs:
        for bucket in (r.get("tokens") or {}).values():
            if isinstance(bucket, dict):
                total_tokens += int(bucket.get("prompt") or 0) + int(bucket.get("completion") or 0)

    stage_recs = [
        r["stage_seconds"] for r in ok_recs
        if isinstance(r.get("stage_seconds"), dict) and r["stage_seconds"]
    ]
    avg_stage_seconds: dict[str, float] = {}
    if stage_recs:
        present = {k for s in stage_recs for k in s}
        ordered = [k for k in _STAGE_KEYS if k in present] + sorted(present - set(_STAGE_KEYS))
        avg_stage_seconds = {
            k: round(sum(float(s.get(k) or 0.0) for s in stage_recs) / len(stage_recs), 2)
            for k in ordered
        }

    return {
        "ok": len(ok_recs),
        "sast_flagged": sum(1 for r in ok_recs if r.get("sast_pred") == 1),
        "screened": len(screened_recs),
        "screen_escalated": len(t2_recs),
        "anchor_grounded": sum(1 for r in t2_recs if (r.get("llm_screen") or {}).get("anchor_grounded")),
        "guard_capped": sum(1 for r in screened_recs if (r.get("llm_screen") or {}).get("guard_capped")),
        "screen_parse_failed": sum(
            1 for r in screened_recs if (r.get("llm_screen") or {}).get("status") != "success"
        ),
        "t1_board_tp": t1_tp,
        "t1_board_fp": t1_fp,
        "t1_board_fn": t1_fn,
        "t1_board_tn": t1_tn,
        "t2_board_tp": t2_tp,
        "t2_board_fp": t2_fp,
        "t2_board_fn": t2_fn,
        "t2_board_tn": t2_tn,
        "t2_uncited_drops": sum(
            1 for r in t2_recs if (r.get("board") or {}).get("verdict_source") == "track2_uncited"
        ),
        "cpg_t2_flows": sum(
            1 for r in t2_recs
            if any(
                f.get("tool") == "llm_screen" and (f.get("taint_paths") or 0) > 0
                for f in (r.get("findings") or [])
            )
        ),
        "total_tokens": total_tokens,
        "avg_stage_seconds": avg_stage_seconds,
    }


def _error_record(s: dict, meta: dict, e: Exception) -> dict:
    return {"sample_id": s["sample_id"], "pair_id": s["pair_id"], "dataset": s["dataset"],
            "label": s["label"], "kind": s["kind"], "cwe": s["cwe"],
            "split": meta.get("split"), "clean": meta.get("clean"), "pipeline": PIPELINE_VERSION,
            "status": "error", "error": f"{e.__class__.__name__}: {e}"[:300]}


def run_evaluation(retry_failed: bool = False, limit: int | None = None) -> None:
    global _stop
    signal.signal(signal.SIGTERM, _on_sigterm)
    state.ensure_dirs()
    os.environ.setdefault("SEMGREP_RULES_DIR", str(state.RULES_DIR.resolve()))

    all_samples = state.load_samples()
    if not all_samples:
        raise RuntimeError(f"No samples in {state.SAMPLES_PATH}. Run the build phase first.")
    splits = split.load_or_create(all_samples)

    # Dev first: calibration and fusion only need dev, so a run cut short
    # can still be reported on whatever part of test it reached.
    samples = (
        _interleaved([s for s in all_samples if splits[s["pair_id"]]["split"] == "dev"])
        + _interleaved([s for s in all_samples if splits[s["pair_id"]]["split"] != "dev"])
    )
    if limit:
        samples = samples[: limit * 2]

    results = state.load_results()
    foreign = sorted({r.get("pipeline") for r in results.values()
                      if r.get("pipeline") and r.get("pipeline") != PIPELINE_VERSION})
    if foreign:
        raise RuntimeError(
            f"{state.RESULTS_PATH} already holds pipeline {foreign}, and this code is {PIPELINE_VERSION}. "
            "Point REALWORLD_RUN at a new directory so the two runs are not mixed."
        )
    cpg_failed = {sid for sid, r in results.items()
                  if REDO_CPG_FAILED and r.get("status") == "ok" and r.get("cpg_status") == "failed"}
    done = {sid for sid, r in results.items() if r.get("status") == "ok" or not retry_failed} - cpg_failed
    todo = [s for s in samples if s["sample_id"] not in done]
    if cpg_failed:
        logger.warning(f"Re-running {len(cpg_failed)} samples whose CPG step failed")
    logger.info(f"{len(samples)} samples, {len(samples) - len(todo)} already done, {len(todo)} to go; "
                f"{WORKERS} workers over {len(ollama_urls())} Ollama and {len(joern_urls()) if USE_CPG else 0} "
                f"Joern server(s); baselines {', '.join(sorted(BASELINES)) or 'off'}"
                f"{'; soft LLM screen on, rule ' + llm_screen.RULE + (f' (>={llm_screen.THRESHOLD:.2f})' if llm_screen.RULE == 'threshold' else '') if llm_screen.ENABLED else ''}")

    # Soft LLM Screen, rule tau only: tune tau_recall on DEV; optional cached baseline llm_context_p reuse.
    tau_meta = (
        llm_screen.ensure_tau(splits, results) if llm_screen.ENABLED and llm_screen.RULE == "tau" else None
    )
    tau_recall = (tau_meta or {}).get("tau_recall")
    llm_context_scores = {}
    if llm_screen.SCORE_SOURCE:
        for r in llm_screen._records_from_path(Path(llm_screen.SCORE_SOURCE)):
            if r.get("sample_id") and r.get("llm_context_p") is not None:
                llm_context_scores[r["sample_id"]] = float(r["llm_context_p"])
    if llm_screen.ENABLED:
        state.update_status(
            llm_screen=True,
            llm_screen_rule=llm_screen.RULE,
            llm_screen_threshold=llm_screen.THRESHOLD if llm_screen.RULE == "threshold" else None,
            tau_recall=tau_recall,
            llm_screen_scores=len(llm_context_scores),
            llm_screen_meta=tau_meta,
        )

    try:
        state.update_status(phase="sast_prescan", detail=None, done=len(samples) - len(todo), total=len(samples),
                            workers=WORKERS, pipeline=PIPELINE_VERSION)
        scan = sast_cache.prescan(
            [s["file"] for s in todo],
            progress=lambda d, t: state.update_status(detail=f"SAST {d}/{t} files"),
        )
        logger.info(f"SAST prescan done: {scan}")
        state.update_status(sast_prescan=scan, detail=None)

        from hackersec.evaluation.realworld import repo_snapshot

        if repo_snapshot.ENABLED:
            missing = sum(repo_snapshot.lookup(s["sample_id"]) is None for s in todo)
            if missing:
                logger.warning(f"{missing}/{len(todo)} samples have no cached repo context; they get no "
                               "cross-file callers. Run the build phase (it needs internet) to fill the cache.")

        shared = Shared(tau_recall=tau_recall, llm_context_scores=llm_context_scores)
        evaluators = [Evaluator(i, shared) for i in range(WORKERS)]
        checked = set()
        for ev in evaluators:
            servers = (ev.client.base_url, ev.joern.base_url if ev.joern else None)
            if servers not in checked:
                ev.wait_ready()
                checked.add(servers)
            ev._checked_at = time.time()
    except Stopped:
        logger.warning("Stopped while waiting on a dependency")
        state.update_status(phase="stopped", waiting_for=None)
        return

    free: queue.Queue = queue.Queue()
    for ev in evaluators:
        free.put(ev)

    def job(s: dict) -> dict:
        ev = free.get()
        try:
            ev.maybe_recheck()
            return ev.evaluate(s, splits[s["pair_id"]])
        finally:
            free.put(ev)

    session_start = time.time()
    finished = 0
    pending: dict = {}
    remaining = iter(todo)
    state.update_status(phase="evaluate")

    def submit_next() -> None:
        if _stop:
            return
        s = next(remaining, None)
        if s is not None:
            pending[pool.submit(job, s)] = s

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        try:
            _wait_for_disk()
        except Stopped:
            pass
        for _ in range(WORKERS):
            submit_next()
        while pending:
            completed, _ = wait(list(pending), return_when=FIRST_COMPLETED)
            for fut in completed:
                s = pending.pop(fut)
                meta = splits[s["pair_id"]]
                try:
                    record = fut.result()
                except Stopped:
                    _stop = True
                    continue
                except Exception as e:  # one broken sample must not end an overnight run
                    logger.exception(f"Sample failed: {s['sample_id']}", exc_info=e)
                    record = _error_record(s, meta, e)
                state.append_jsonl(state.RESULTS_PATH, record)
                results[s["sample_id"]] = record
                live = _live_metrics(results)
                finished += 1
                rate = (time.time() - session_start) / finished
                left = len(todo) - finished
                state.update_status(
                    phase="evaluate",
                    detail=f"{meta['split']} {s['dataset']} {s['kind']} {s['function']}",
                    done=len(samples) - left,
                    total=len(samples),
                    sec_per_sample=round(rate, 1),
                    eta_hours=round(rate * left / 3600, 1),
                    live_metrics=live,
                )
                screen_str = f" screen_p={record['llm_screen_p']}" if record.get("llm_screen_p") is not None else ""
                vsrc = (record.get("board") or {}).get("verdict_source") if record.get("gate_origin") else None
                vsrc_str = f" src={vsrc}" if vsrc else ""
                logger.info(
                    f"[{len(samples) - left}/{len(samples)}] {record['status']} {record.get('split')} "
                    f"label={s['label']} sast={record.get('n_findings')} "
                    f"gate={record.get('gate_origin') or 'safe'}{screen_str} "
                    f"board={record.get('board_pred')}{vsrc_str} llm={record.get('llm_only_pred')} "
                    f"p={record.get('p_vulnerable')} "
                    f"({record.get('seconds')}s) {s['sample_id']}"
                )
                if finished % 25 == 0:
                    stages = " ".join(f"{k}={v}s" for k, v in live["avg_stage_seconds"].items())
                    logger.info(
                        f"[digest ok={live['ok']}] sast={live['sast_flagged']} "
                        f"screen={live['screened']}->esc={live['screen_escalated']} "
                        f"(anc={live['anchor_grounded']} cap={live['guard_capped']} fail={live['screen_parse_failed']}) "
                        f"T1={live['t1_board_tp']}/{live['t1_board_fp']}/{live['t1_board_fn']}/{live['t1_board_tn']} "
                        f"T2={live['t2_board_tp']}/{live['t2_board_fp']}/{live['t2_board_fn']}/{live['t2_board_tn']} "
                        f"(uncited={live['t2_uncited_drops']} cpg_t2={live['cpg_t2_flows']}) "
                        f"tok={live['total_tokens']}"
                        + (f" avg_s({stages})" if stages else "")
                    )
                try:
                    _wait_for_disk()
                except Stopped:
                    pass
                submit_next()

    results = state.load_results()
    # Refresh tau_recall from whatever DEV llm_context_p the run produced (next start reuses it).
    if llm_screen.ENABLED and llm_screen.RULE == "tau" and not _stop:
        tau_meta = llm_screen.ensure_tau(splits, results)
        if tau_meta:
            state.update_status(tau_recall=tau_meta.get("tau_recall"), llm_screen_meta=tau_meta)
    state.update_status(
        phase="stopped" if _stop else "evaluate_done",
        detail=None,
        waiting_for=None,
        done=sum(1 for s in samples if s["sample_id"] in results),
        total=len(samples),
        eta_hours=None,
        live_metrics=_live_metrics(results),
    )
