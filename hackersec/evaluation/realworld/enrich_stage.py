"""
Findings that go through Joern, RAG and the Board.

Pipeline per function:

  gate      Semgrep, Bandit, CodeQL           -> origin "sast"
  screen    Soft LLM Screen (context verdict) -> origin "llm_screen"
  enrich    AST sink scanner, Joern taint, RAG    (for either origin)
  board     Static Indictment -> Defender -> Prosecutor rebuttal -> Judge

The AST scanner is not a gate. It adds sink and parameter-taint leads to a
function something else already flagged. A Soft-LLM-Screen candidate with no
AST lead still needs a concrete target for Joern and RAG, so it gets a
synthetic lead covering the whole function, built from the screen's suspicion.
"""

from __future__ import annotations

import copy
import re

from hackersec.analysis.dedup import dedup_findings
from hackersec.analysis.schema import Finding

SCREEN_TOOL = "llm_screen"
SCREEN_RULE_ID = "HS-LLM-SCREEN"
_MESSAGE_CHARS = 300
_DEFAULT_SUSPICION = "the LLM+context screen rated this function suspicious"
_CWE_RE = re.compile(r"CWE-(\d+)", re.I)


def _validated_cwes(raw_cwe: str | None, valid_cwes: set[str] | None = None) -> list[str]:
    """Return a validated CWE retrieval hint, constrained to `valid_cwes` (the
    local RAG KB's CWE set) when provided so LLM-guessed IDs are never cited
    without a matching KB definition."""
    if not raw_cwe:
        return []
    m = _CWE_RE.search(str(raw_cwe))
    if not m:
        return []
    cwe = f"CWE-{m.group(1)}"
    if valid_cwes is not None and cwe not in valid_cwes:
        return []
    return [cwe]


def screen_lead(
    sample: dict,
    suspicion: str | None,
    anchor: dict | None = None,
    valid_cwes: set[str] | None = None,
) -> Finding:
    """Pseudo-SAST lead for a Soft-LLM-Screen candidate.

    When `anchor` carries a grounded single-line target (`target_line` +
    `code_span`), the lead pins `line_start == line_end == target_line` so
    Joern runs backward taint slicing on that exact line, attaches a KB-verified
    CWE retrieval hint for RAG, and preserves the code snippet + untrusted input
    for the Track 2 Board. Without a grounded anchor, falls back to a synthetic
    whole-function lead.
    """
    text = (suspicion or "").strip() or _DEFAULT_SUSPICION
    fn_start, fn_end = sample["line_start"], sample["line_end"]

    tline = None
    if anchor and anchor.get("anchor_grounded") and anchor.get("target_line") is not None:
        try:
            cand = int(anchor["target_line"])
            if fn_start <= cand <= fn_end:
                tline = cand
        except (TypeError, ValueError):
            tline = None

    if tline is not None:
        inp = str(anchor.get("untrusted_input") or "").strip()
        risky = str(anchor.get("risky_operation") or "").strip()
        why = str(anchor.get("why_guard_fails") or "").strip()
        detail = f"{risky} — {why}" if (risky and why) else (risky or text)
        prefix = f"Soft LLM Screen anchor (input={inp})" if inp else "Soft LLM Screen anchor"
        span = str(anchor.get("code_span") or "").strip()[:240] or None
        cwes = _validated_cwes(anchor.get("suspected_cwe"), valid_cwes)
        return Finding(
            job_id="realworld",
            file_path=sample["file"],
            line_start=tline,
            line_end=tline,
            rule_id=f"{SCREEN_RULE_ID}:{cwes[0]}" if cwes else SCREEN_RULE_ID,
            tool=SCREEN_TOOL,
            severity="low",
            message=f"{prefix}: {detail}"[:_MESSAGE_CHARS],
            cwe_ids=cwes,
            code_snippet=span,
        )

    return Finding(
        job_id="realworld",
        file_path=sample["file"],
        line_start=fn_start,
        line_end=fn_end,
        rule_id=SCREEN_RULE_ID,
        tool=SCREEN_TOOL,
        severity="low",
        message=f"Soft LLM Screen suspicion: {text}"[:_MESSAGE_CHARS],
        cwe_ids=_validated_cwes(anchor.get("suspected_cwe"), valid_cwes) if anchor else [],
    )


def active_findings(
    origin: str | None,
    gate_findings: list[Finding],
    ast_findings: list[Finding],
    sample: dict,
    suspicion: str | None,
    anchor: dict | None = None,
    valid_cwes: set[str] | None = None,
) -> list[Finding]:
    """Findings for Joern, RAG and the Board; empty when nothing flagged the function.

    Inputs are copied, because Joern and RAG attach their results to the
    findings in place. For Track 2 (`llm_screen`), a grounded Pseudo-SAST
    anchor is ALWAYS merged alongside any AST sink leads so Joern backward
    slicing, RAG retrieval, and the Prosecutor never lose the anchored line.
    """
    if origin is None:
        return []
    gate_copy = copy.deepcopy(list(gate_findings))
    ast_copy = copy.deepcopy(list(ast_findings))

    if origin == "llm_screen":
        has_anchor = bool(anchor and anchor.get("anchor_grounded") and anchor.get("target_line") is not None)
        if has_anchor:
            lead = screen_lead(sample, suspicion, anchor=anchor, valid_cwes=valid_cwes)
            return dedup_findings([lead] + gate_copy + ast_copy)

    merged = dedup_findings(gate_copy + ast_copy)
    if merged:
        return merged
    return [screen_lead(sample, suspicion, anchor=anchor, valid_cwes=valid_cwes)]
