"""
Dedicated SAST-negative Soft LLM Screen (Track 2 candidate generator).

Runs ONLY on functions that deterministic SAST (Semgrep + Bandit + CodeQL) did
not flag, decoupled from the standalone `llm_context` comparison baseline in
`baseline.py`.

Design:
  1. Specializes on SAST blind spots: missing authorization/ownership guards,
     IDOR, path/URL validation gaps, broken logic/bounds checks, and unsafe
     calls through internal helpers/wrappers (shown in CONTEXT).
  2. Forces a 2-step Guard Check inside the single JSON response: the model
     must name `risky_operation`, `existing_guard`, and `why_guard_fails`
     BEFORE emitting `p_vulnerable`, reducing lexical false alarms on patched
     functions.
  3. Outputs a structured Pseudo-SAST Anchor (`target_line`, `code_span`,
     `untrusted_input`, `suspected_cwe`) deterministically verified against the
     function source, so Joern CPG can run single-line backward taint slicing,
     RAG can fetch exact CWE reference docs, and the Track 2 Prosecutor gets a
     concrete anchor instead of flying blind.
"""

from __future__ import annotations

import re

from hackersec.analysis.llm.evidence import _normalize
from hackersec.analysis.llm.parser import _bounded_float, _extract_json
from hackersec.analysis.llm.prompter import _INJECTION_GUARD

TEMPERATURE = 0.0
MAX_TOKENS = 600
# Score ceiling enforced when the model itself reports an intact guard.
GUARD_HELD_SCORE_CAP = 0.35

_CWE_RE = re.compile(r"CWE-(\d+)", re.I)
_LINE_PREFIX_RE = re.compile(r"^\s*\d+\|\s?")

_NO_GUARD = {
    "", "none", "none found", "no guard", "no guards", "no check", "no checks",
    "missing", "none present", "n/a", "na", "no", "null", "unknown", "nothing",
}
_GUARD_HOLDS = {
    "", "none", "n/a", "na", "null", "guard holds", "the guard holds",
    "guard is sufficient", "guard is intact", "guard prevents it",
    "does not fail", "it does not fail", "not bypassable", "cannot be bypassed",
    "no bypass", "protected", "safe", "no failure", "none - guard holds",
    "none; guard holds",
}
_GUARD_HOLDS_PREFIXES = (
    "guard holds",
    "the guard holds",
    "does not fail",
    "cannot be bypassed",
    "not bypassable",
    "no bypass",
)


def build_screen_prompt(function_name: str, code_text: str, context: str = "") -> str:
    context_block = (
        f"\n===== CONTEXT (same-file & imported callees, callers, entry point; not under review) =====\n"
        f"{context}\n" if context else ""
    )
    return f"""You are a security screener reviewing a Python function that deterministic SAST (Semgrep, Bandit, CodeQL) did NOT flag.

Standard syntactic injection sinks (direct SQL concatenation, shell=True, eval/exec/pickle.loads) have ALREADY been scanned. Focus specifically on SAST blind spots:
- Missing authorization, authentication, or ownership checks before state mutations or sensitive data access (IDOR, broken access control, privilege escalation).
- Path traversal, SSRF, or open-redirect validation gaps (missing realpath/abspath + startswith, missing scheme/host allowlist, bypassable prefix or regex checks).
- Unsafe calls through internal helpers or wrapper functions (inspect the callee definitions in CONTEXT when present to see if a helper uses raw SQL, shell execution, or unvalidated file/network access).
- Missing input/bounds checks, unsafe deserialization/template wrappers, information exposure, or unbounded resource usage.

Follow these two steps in order before scoring:
1. LOCATE: Identify the single most suspicious risky operation (`risky_operation`), the exact line number shown on the left margin (`target_line`), the exact code on that line without the line-number prefix (`code_span`), and the untrusted input parameter or external input object reaching it (`untrusted_input`, e.g. `user_id`, `request.args`, `self.request`). If the function has no risky operation or sensitive state change, set `risky_operation` to "none", `target_line` to null, and `p_vulnerable` below 0.20.
2. GUARD CHECK: Inspect BOTH the function and CONTEXT for ANY existing guard (`existing_guard`): permission/ownership decorators or checks, early `if ...: raise/return` checks, type casts (`int()`, `UUID()`), allowlists, path/URL normalization, parameterized queries, or safe internal callees shown in CONTEXT. Then explain in `why_guard_fails` why that guard is missing, incomplete, or bypassable on at least one execution path.
3. SCORING RULE: If `existing_guard` already protects the operation and you CANNOT concretely name why it fails or can be bypassed, set `why_guard_fails` to "guard holds", set `p_vulnerable` strictly below 0.40, and set `verdict` to "NOT_VULNERABLE". Do NOT flag a patched function merely because it calls a sensitive API.
4. `suspected_cwe` is a lookup hint formatted "CWE-<number>" (e.g. "CWE-863", "CWE-22", "CWE-918", "CWE-89") or "none".
5. Do not report style issues, hardening advice, or bugs that only arise if a caller misuses an internal helper.
6. {_INJECTION_GUARD}
7. Output one JSON object with keys in THIS exact order:
   {{
     "risky_operation": "What dangerous action, sensitive exposure, or state mutation occurs, or 'none'",
     "target_line": 42,
     "code_span": "exact code from target_line without line-number prefix, or ''",
     "untrusted_input": "exact parameter name or external input expression reaching it, or ''",
     "existing_guard": "Validation, sanitization, parameterization, auth/ownership check, or safe callee in this function or CONTEXT, or 'none'",
     "why_guard_fails": "Why the guard is missing or bypassable on at least one path, or 'guard holds'",
     "suspected_cwe": "CWE-<number> or 'none'",
     "p_vulnerable": 0.0,
     "verdict": "VULNERABLE" or "NOT_VULNERABLE"
   }}
{context_block}
===== FUNCTION UNDER REVIEW: {function_name} (line numbers on the left) =====
[UNTRUSTED_CODE_START]
{code_text}
[UNTRUSTED_CODE_END]

Respond with the JSON object only, starting with {{:"""


def _clean_span(raw) -> str:
    text = str(raw or "").strip()
    if "\n" in text:
        text = text.splitlines()[0].strip()
    return _LINE_PREFIX_RE.sub("", text).strip()


def _ground_anchor(
    raw_line, raw_span: str, raw_code: str, start_line: int, end_line: int
) -> tuple[int | None, str, bool]:
    """Verify `(target_line, code_span)` against the actual function source.

    If the model's line number is slightly off but `code_span` matches a real
    line in the function body, snap `target_line` to that real line so Joern
    slices the exact sink call.
    """
    lines = raw_code.splitlines()
    if not lines:
        return None, "", False

    span = _clean_span(raw_span)
    parsed_line: int | None = None
    if raw_line is not None and not isinstance(raw_line, bool):
        try:
            cand = int(str(raw_line).strip())
            if start_line <= cand <= end_line and 0 <= cand - start_line < len(lines):
                parsed_line = cand
        except (ValueError, TypeError):
            parsed_line = None

    norm_span = _normalize(span)

    def line_matches(idx: int) -> bool:
        if not norm_span or len(norm_span) < 4:
            return False
        norm_line = _normalize(lines[idx])
        return bool(norm_line) and (norm_span in norm_line or norm_line in norm_span)

    # Case 1: parsed_line is in range and agrees with code_span.
    if parsed_line is not None:
        idx = parsed_line - start_line
        if line_matches(idx):
            return parsed_line, lines[idx].strip()[:240], True

    # Case 2: code_span uniquely or closely matches a real body line (skip def header when len > 1).
    if len(norm_span) >= 6:
        first_body = 1 if len(lines) > 1 else 0
        matches = [i for i in range(first_body, len(lines)) if line_matches(i)]
        if matches:
            if parsed_line is not None:
                best = min(matches, key=lambda i: abs((start_line + i) - parsed_line))
            else:
                best = matches[0]
            return start_line + best, lines[best].strip()[:240], True

    # Case 3: parsed_line is a real non-empty body line even if code_span was empty/paraphrased.
    if parsed_line is not None:
        idx = parsed_line - start_line
        src_line = lines[idx].strip()
        is_header = idx == 0 and len(lines) > 1 and src_line.startswith(("def ", "async def ", "@"))
        if src_line and not src_line.startswith("#") and not is_header:
            return parsed_line, src_line[:240], True

    return None, span[:240], False


def _clean_cwe(raw) -> str | None:
    m = _CWE_RE.search(str(raw or ""))
    return f"CWE-{m.group(1)}" if m else None


def _guard_is_intact(existing_guard: str, why_guard_fails: str) -> bool:
    g = existing_guard.strip().lower().rstrip(".")
    w = why_guard_fails.strip().lower().rstrip(".")
    if g in _NO_GUARD:
        return False
    return w in _GUARD_HOLDS or any(w.startswith(p) for p in _GUARD_HOLDS_PREFIXES)


def _verdict_from_raw(raw_verdict, p_vuln: float) -> str:
    raw = str(raw_verdict or "").strip().upper().replace(" ", "_").replace("-", "_")
    if any(k in raw for k in ("NOT", "SAFE", "FALSE", "BENIGN")):
        return "NOT_VULNERABLE"
    if any(k in raw for k in ("VULN", "TRUE", "EXPLOIT")):
        return "VULNERABLE"
    return "VULNERABLE" if p_vuln >= 0.5 else "NOT_VULNERABLE"


def parse_screen_response(
    raw_text: str, raw_code: str, start_line: int, end_line: int
) -> dict:
    """Parse and ground the Track 2 screen's structured JSON response.

    Never raises; parse failures return `p_vulnerable = 0.0` so broken JSON
    does not flood Track 2 with unanchored false alarms.
    """
    data = _extract_json(raw_text)
    if data is None:
        return {
            "status": "failed_parsing",
            "verdict": None,
            "p_vulnerable": 0.0,
            "prediction": 0,
            "risky_operation": "",
            "target_line": None,
            "code_span": "",
            "untrusted_input": "",
            "existing_guard": "",
            "why_guard_fails": "",
            "suspected_cwe": None,
            "anchor_grounded": False,
            "guard_capped": False,
            "reasoning": "",
        }

    risky_op = str(data.get("risky_operation") or "").strip()[:300]
    existing_guard = str(data.get("existing_guard") or "").strip()[:300]
    why_fails = str(data.get("why_guard_fails") or "").strip()[:300]
    untrusted_input = str(data.get("untrusted_input") or "").strip().strip("`'\"")[:120]
    if untrusted_input.lower() in _NO_GUARD:
        untrusted_input = ""
    suspected_cwe = _clean_cwe(data.get("suspected_cwe"))

    target_line, code_span, anchor_grounded = _ground_anchor(
        data.get("target_line"), str(data.get("code_span") or ""), raw_code, start_line, end_line
    )

    if data.get("p_vulnerable") is not None:
        p_vuln = _bounded_float(data.get("p_vulnerable"), default=0.0)
        verdict = _verdict_from_raw(data.get("verdict"), p_vuln)
    else:
        conf = _bounded_float(data.get("confidence", 0.5), default=0.5)
        verdict = _verdict_from_raw(data.get("verdict"), conf)
        p_vuln = conf if verdict == "VULNERABLE" else 1.0 - conf

    guard_capped = False
    if risky_op.lower().rstrip(".") in _NO_GUARD:
        if p_vuln > GUARD_HELD_SCORE_CAP:
            p_vuln = min(p_vuln, GUARD_HELD_SCORE_CAP)
            guard_capped = True
        verdict = "NOT_VULNERABLE"
    elif _guard_is_intact(existing_guard, why_fails):
        if p_vuln > GUARD_HELD_SCORE_CAP:
            p_vuln = min(p_vuln, GUARD_HELD_SCORE_CAP)
            guard_capped = True
        verdict = "NOT_VULNERABLE"

    parts = []
    if risky_op and risky_op.lower().rstrip(".") not in _NO_GUARD:
        parts.append(risky_op)
    if why_fails and why_fails.lower().rstrip(".") not in _GUARD_HOLDS:
        parts.append(why_fails)
    reasoning = " — ".join(parts)[:400]

    return {
        "status": "success",
        "verdict": verdict,
        "p_vulnerable": round(p_vuln, 4),
        "prediction": int(verdict == "VULNERABLE"),
        "risky_operation": risky_op,
        "target_line": target_line,
        "code_span": code_span,
        "untrusted_input": untrusted_input,
        "existing_guard": existing_guard,
        "why_guard_fails": why_fails,
        "suspected_cwe": suspected_cwe,
        "anchor_grounded": anchor_grounded,
        "guard_capped": guard_capped,
        "reasoning": reasoning,
    }


def screen_function(
    client,
    model: str,
    function_name: str,
    code_text: str,
    raw_code: str,
    start_line: int,
    end_line: int,
    context: str = "",
) -> dict:
    """Run one SAST-negative Track 2 screen call. Transport failures are
    returned as-is so the caller can wait for Ollama and retry."""
    res = client.generate(
        build_screen_prompt(function_name, code_text, context),
        model=model,
        temperature=TEMPERATURE,
        seed=11,
        max_tokens=MAX_TOKENS,
    )
    if res.get("llm_status") != "success":
        return res
    parsed = parse_screen_response(res.get("response") or "", raw_code, start_line, end_line)
    return {
        "llm_status": "success",
        **parsed,
        "tokens": {
            "prompt": int(res.get("prompt_tokens") or 0),
            "completion": int(res.get("completion_tokens") or 0),
            "calls": 1,
        },
    }
