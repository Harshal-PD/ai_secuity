"""
Callers elsewhere in the repository, and web-framework entry points.

context.py only sees the changed file, because that is all the dataset
stores. Whether a flagged function is reachable with attacker input usually
depends on its callers in other modules, or on it being a request handler that
the framework calls directly. Given the other Python files of the repository
at the same commit, this finds both.

Calls are resolved by name and imports, without type inference: `f(...)`
counts when the file imports `f` from the target module, `mod.f(...)` when it
imports the module, and `obj.method(...)` only when the file also names the
method's class. A call that matches by name alone is not reported.
"""

import ast
import os
import posixpath
import re
import warnings
from pathlib import Path, PurePosixPath

from hackersec.analysis.llm.context import _FUNCS, _numbered, _target

REPO_CONTEXT_CHARS = int(os.getenv("LLM_REPO_CONTEXT_CHARS", "1200"))
MAX_CALLERS = 2
MAX_CALLEES = 3
CALLEE_BODY_LINES = 6
STORED_SITES = 10
LINE_CHARS = 160
MAX_COMPANION_BYTES = 400_000

# Builtin / stdlib / generic method names skipped when heuristically resolving
# object-attribute calls (`obj.method(...)`) across imported companion files.
_GENERIC_ATTRS = {
    "get", "set", "pop", "put", "add", "append", "extend", "update", "items",
    "keys", "values", "read", "write", "close", "flush", "seek", "open",
    "join", "split", "rsplit", "strip", "lstrip", "rstrip", "replace",
    "format", "encode", "decode", "lower", "upper", "startswith", "endswith",
    "match", "search", "sub", "findall", "find", "index", "count", "copy",
    "clear", "sort", "remove", "insert", "info", "debug", "warning", "error",
    "exception", "critical", "log", "isinstance", "len", "str", "int", "float",
    "bool", "list", "dict", "tuple", "type", "super", "next", "iter",
}

_ROUTE_METHODS = {"route", "get", "post", "put", "patch", "delete", "head", "options", "websocket", "api_route"}
_VIEW_DECORATORS = {
    "api_view", "action", "view_config", "expose", "require_http_methods", "require_POST", "require_GET",
    "require_safe", "csrf_exempt", "login_required", "permission_required",
}
_VIEW_BASES = ("View", "ViewSet", "APIView", "Handler", "Resource", "MethodView", "Endpoint", "Controller")
_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "dispatch"}
_URL_CALLS = {"path", "re_path", "url", "add_url_rule", "add_route", "add_api_route", "Rule", "Route"}
_URL_HINTS = ("urlpatterns", "add_url_rule", "add_route", "add_api_route", "Rule(", "Route(")


def _parse(source: str):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            return ast.parse(source)
    except (SyntaxError, ValueError):
        return None


def _name(node) -> str | None:
    return node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None


def _dotted(node) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def _clip(text: str) -> str:
    text = text.strip()
    return text if len(text) <= LINE_CHARS else text[: LINE_CHARS - 3] + "..."


def _locate(source: str, start: int, end: int):
    """(tree, target def, enclosing class or None), or None if unparseable."""
    tree = _parse(source)
    if tree is None:
        return None
    target = _target([n for n in ast.walk(tree) if isinstance(n, _FUNCS)], start, end)
    if target is None:
        return None
    cls = next((n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and target in n.body), None)
    return tree, target, cls


def _module_parts(path: str) -> list[str]:
    parts = list(PurePosixPath(path).with_suffix("").parts)
    return parts[:-1] if parts and parts[-1] == "__init__" else parts


def _suffix_match(dotted: str | None, parts: list[str]) -> bool:
    seg = [s for s in (dotted or "").split(".") if s]
    return bool(seg) and parts[-len(seg):] == seg


# ── Entry points ────────────────────────────────────────────────────────────

def _is_route_decorator(d) -> bool:
    node = d.func if isinstance(d, ast.Call) else d
    name = _name(node)
    if name in _VIEW_DECORATORS:
        return True
    if isinstance(d, ast.Call) and isinstance(node, ast.Attribute) and name in _ROUTE_METHODS:
        first = d.args[0] if d.args else None
        return name == "route" or (isinstance(first, ast.Constant) and isinstance(first.value, str))
    return False


def _url_registration(files: dict[str, str], name: str) -> dict | None:
    for path in sorted(files):
        text = files[path]
        if name not in text or not any(h in text for h in _URL_HINTS):
            continue
        tree = _parse(text)
        if tree is None:
            continue
        lines = text.splitlines()
        for call in ast.walk(tree):
            if not (isinstance(call, ast.Call) and _name(call.func) in _URL_CALLS):
                continue
            values = list(call.args) + [k.value for k in call.keywords]
            if any(_name(n) == name for v in values for n in ast.walk(v)):
                return {"kind": "url", "path": path, "line": call.lineno, "text": _clip(lines[call.lineno - 1])}
    return None


def entry_point(source: str, start: int, end: int, files: dict[str, str] | None = None) -> dict | None:
    """How a web framework reaches the function, if it does: a route or view
    decorator, an HTTP-method handler on a view class, or a URL registration
    in another file."""
    located = _locate(source, start, end)
    if located is None:
        return None
    _, target, cls = located
    lines = source.splitlines()
    for d in target.decorator_list:
        if _is_route_decorator(d):
            return {"kind": "decorator", "path": None, "line": d.lineno, "text": _clip(lines[d.lineno - 1])}
    handler = cls is not None and (target.name in _HTTP_METHODS or target.name.startswith("do_"))
    if handler and any((_name(b) or "").endswith(_VIEW_BASES) for b in cls.bases):
        return {"kind": "view_method", "path": None, "line": cls.lineno, "text": _clip(lines[cls.lineno - 1])}
    if files:
        return _url_registration(files, cls.name if handler else target.name)
    return None


# ── Callers in other files ──────────────────────────────────────────────────

def _local_names(tree, parts: list[str], name: str) -> tuple[set[str], set[str]]:
    """Names under which this file can call the target: the function itself
    (`from mod import f`) and the target module (`import pkg.mod`)."""
    funcs, mods = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            from_target = _suffix_match(node.module, parts) or (node.level > 0 and node.module is None)
            from_parent = _suffix_match(node.module, parts[:-1]) or (node.level > 0 and node.module is None)
            for a in node.names:
                if from_target and a.name in (name, "*"):
                    funcs.add(name if a.name == "*" else a.asname or a.name)
                elif parts and from_parent and a.name == parts[-1]:
                    mods.add(a.asname or a.name)
        elif isinstance(node, ast.Import):
            for a in node.names:
                if _suffix_match(a.name, parts):
                    mods.add(a.asname or a.name)
    return funcs, mods


def _call_sites(text: str, parts: list[str], name: str, cls_name: str | None) -> list[int]:
    tree = _parse(text)
    if tree is None:
        return []
    funcs, mods = _local_names(tree, parts, name)
    method_ok = cls_name is not None and re.search(rf"\b{re.escape(cls_name)}\b", text) is not None
    out = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        f = n.func
        if isinstance(f, ast.Name) and f.id in funcs:
            out.append(n.lineno)
        elif isinstance(f, ast.Attribute) and f.attr == name and (_dotted(f.value) in mods or method_ok):
            out.append(n.lineno)
    return sorted(set(out))


def _shared_prefix(a: str, b: str) -> int:
    n = 0
    for x, y in zip(PurePosixPath(a).parts, PurePosixPath(b).parts):
        if x != y:
            break
        n += 1
    return n


def find_callers(files: dict[str, str], target_path: str, source: str, start: int, end: int) -> dict:
    """Call sites of the function in the other files, nearest files first."""
    empty = {"call_sites": 0, "caller_files": 0, "sites": []}
    located = _locate(source, start, end)
    if located is None:
        return empty
    _, target, cls = located
    if target.name == "__init__" and cls is not None:
        name, cls_name = cls.name, None
    elif target.name.startswith("__"):
        return empty
    else:
        name, cls_name = target.name, cls.name if cls is not None else None
    parts = _module_parts(target_path)

    sites = []
    for path in sorted(files, key=lambda p: (-_shared_prefix(p, target_path), p)):
        text = files[path]
        if path == target_path or name not in text:
            continue
        lines = text.splitlines()
        tree_funcs = None
        for line in _call_sites(text, parts, name, cls_name):
            if tree_funcs is None:
                tree = _parse(text)
                tree_funcs = [n for n in ast.walk(tree) if isinstance(n, _FUNCS)] if tree else []
            covering = [n for n in tree_funcs if n.lineno <= line <= (n.end_lineno or n.lineno)]
            caller = max(covering, key=lambda n: n.lineno) if covering else None
            snippet = _numbered(lines, caller.lineno, caller.lineno) if caller else []
            snippet += _numbered(lines, max(caller.lineno + 1 if caller else 1, line - 1), line + 1)
            sites.append({"path": path, "line": line, "caller_line": caller.lineno if caller else None,
                          "snippet": [_clip(s) if len(s) > LINE_CHARS else s for s in snippet]})

    distinct, seen = [], set()
    for s in sites:
        key = (s["path"], s["caller_line"] or s["line"])
        if key not in seen:
            seen.add(key)
            distinct.append(s)
    return {"call_sites": len(sites), "caller_files": len({s["path"] for s in sites}),
            "sites": distinct[:STORED_SITES]}


# ── Cross-file 1-hop callees (from local companion files) ──────────────────

def _resolve_module_path(
    level: int, mod: str, target_dir: PurePosixPath, repo_files: set[str]
) -> str | None:
    """Resolve a local import (relative or absolute) against companion files."""
    parts = [p for p in (mod or "").split(".") if p]

    def hit(candidate) -> str | None:
        norm = posixpath.normpath(str(candidate))
        return norm if norm in repo_files else None

    if level > 0:
        base = target_dir
        for _ in range(level - 1):
            base = base.parent
        rel = base.joinpath(*parts) if parts else base
        if parts:
            found = hit(f"{rel}.py")
            if found:
                return found
        return hit(rel / "__init__.py")

    if not parts:
        return None
    rel = PurePosixPath(*parts)
    for anc in (target_dir, *target_dir.parents):
        found = hit(anc / f"{rel}.py") or hit(anc / rel / "__init__.py")
        if found:
            return found
    return None


def _target_imports(
    tree: ast.AST, target_rel_path: str, repo_files: set[str]
) -> tuple[dict[str, tuple[str, str]], dict[str, str], list[str]]:
    """Map imported symbols and modules to local companion files.

    Returns:
      symbol_map: local_name -> (companion_rel_path, original_symbol_name)
      module_map: local_mod_name -> companion_rel_path
      imported_files: ordered list of local companion files imported by target
    """
    target_dir = PurePosixPath(target_rel_path).parent
    symbol_map: dict[str, tuple[str, str]] = {}
    module_map: dict[str, str] = {}
    imported_files: list[str] = []

    def note_file(path: str | None) -> str | None:
        if path and path != target_rel_path:
            if path not in imported_files:
                imported_files.append(path)
            return path
        return None

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                resolved = note_file(_resolve_module_path(0, a.name, target_dir, repo_files))
                if resolved:
                    if a.asname:
                        module_map[a.asname] = resolved
                    else:
                        module_map[a.name] = resolved
                        if "." not in a.name:
                            module_map[a.name] = resolved
        elif isinstance(node, ast.ImportFrom):
            level, mod = node.level or 0, node.module or ""
            mod_file = note_file(_resolve_module_path(level, mod, target_dir, repo_files))
            for a in node.names:
                if a.name == "*":
                    continue
                local = a.asname or a.name
                sub_mod = f"{mod}.{a.name}" if mod else a.name
                sub_file = note_file(_resolve_module_path(level, sub_mod, target_dir, repo_files))
                if sub_file:
                    module_map[local] = sub_file
                elif mod_file:
                    symbol_map[local] = (mod_file, a.name)

    return symbol_map, module_map, imported_files


def _callee_snippet(node: ast.AST, lines: list[str], max_lines: int = CALLEE_BODY_LINES) -> list[str]:
    """Signature + docstring or first lines of a callee function/method."""
    start = node.lineno
    decs = getattr(node, "decorator_list", None) or []
    if decs and 0 < node.lineno - decs[-1].lineno <= 2:
        start = decs[-1].lineno
    end = min(getattr(node, "end_lineno", None) or node.lineno, start + max_lines - 1)
    return [_clip(s) if len(s) > LINE_CHARS else s for s in _numbered(lines, start, end)]


def _find_def_in_tree(tree: ast.AST, name: str, class_hint: str | None = None):
    """Find a function/method named `name` (or class `__init__` when `name` is a class)."""
    top_funcs = []
    methods = []
    classes = []
    for node in tree.body if isinstance(tree, ast.Module) else []:
        if isinstance(node, _FUNCS) and node.name == name:
            top_funcs.append(node)
        elif isinstance(node, ast.ClassDef):
            if node.name == name:
                classes.append(node)
            for item in node.body:
                if isinstance(item, _FUNCS) and item.name == name:
                    methods.append((node.name, item))
    if top_funcs:
        return top_funcs[0]
    if methods:
        if class_hint:
            hint = class_hint.lower()
            for cname, fn in methods:
                if hint in cname.lower() or cname.lower() in hint:
                    return fn
        return methods[0][1]
    if classes:
        cls = classes[0]
        init = next((m for m in cls.body if isinstance(m, _FUNCS) and m.name == "__init__"), None)
        return init or cls
    return None


def find_callees(
    root: Path | None,
    target_rel_path: str,
    source: str,
    start: int,
    end: int,
    max_callees: int = MAX_CALLEES,
) -> list[dict]:
    """Extract 1-hop callee signatures + first lines from local companion files.

    Runs fully offline against the companion `.py` files already stored under
    `root` (e.g. via `backfill_companions.py`). Only searches files actually
    imported by the target file so unrelated caller files do not leak in.
    """
    if root is None or not target_rel_path:
        return []
    root_path = Path(root)
    if not root_path.is_dir():
        return []

    target_norm = posixpath.normpath(target_rel_path.replace("\\", "/").lstrip("/"))
    located = _locate(source, start, end)
    if located is None:
        return []
    tree, target, _ = located

    disk_files: dict[str, Path] = {}
    try:
        for p in root_path.rglob("*.py"):
            try:
                rel = p.relative_to(root_path).as_posix()
            except ValueError:
                continue
            if rel != target_norm:
                disk_files[rel] = p
    except OSError:
        return []
    if not disk_files:
        return []

    symbol_map, module_map, imported_files = _target_imports(tree, target_norm, set(disk_files))
    if not imported_files:
        return []

    # Same-file callees are already rendered by context.function_context().
    same_file_defs = {n.name for n in ast.walk(tree) if isinstance(n, _FUNCS) and n is not target}

    # Collect calls inside target in source order.
    calls: list[tuple[int, int, str, str | None, str]] = []
    for n in ast.walk(target):
        if not isinstance(n, ast.Call):
            continue
        f = n.func
        if isinstance(f, ast.Name):
            calls.append((n.lineno, n.col_offset, "direct", None, f.id))
        elif isinstance(f, ast.Attribute):
            calls.append((n.lineno, n.col_offset, "attr", _dotted(f.value), f.attr))
    calls.sort(key=lambda c: (c[0], c[1], c[2], c[3] or "", c[4]))

    parsed_cache: dict[str, tuple[ast.AST, list[str]] | None] = {}

    def load_file(rel: str) -> tuple[ast.AST, list[str]] | None:
        if rel not in parsed_cache:
            path = disk_files.get(rel)
            if path is None:
                parsed_cache[rel] = None
            else:
                try:
                    if path.stat().st_size > MAX_COMPANION_BYTES:
                        parsed_cache[rel] = None
                    else:
                        text = path.read_text(encoding="utf-8", errors="replace")
                        ftree = _parse(text)
                        parsed_cache[rel] = (ftree, text.splitlines()) if ftree is not None else None
                except OSError:
                    parsed_cache[rel] = None
        return parsed_cache[rel]

    results: list[dict] = []
    seen_defs: set[tuple[str, int]] = set()
    seen_calls: set[tuple[str, str | None, str]] = set()

    def record(rel: str, node: ast.AST, lines: list[str]) -> bool:
        key = (rel, node.lineno)
        if key in seen_defs:
            return False
        seen_defs.add(key)
        results.append({
            "path": rel,
            "name": getattr(node, "name", ""),
            "line": node.lineno,
            "snippet": _callee_snippet(node, lines),
        })
        return True

    # Pass 1: exact symbol imports (`from mod import fn`) and module calls (`mod.fn(...)`).
    remaining_attrs: list[tuple[str | None, str]] = []
    for _, _, kind, base, name in calls:
        if len(results) >= max_callees:
            break
        ckey = (kind, base, name)
        if ckey in seen_calls:
            continue
        seen_calls.add(ckey)

        if kind == "direct":
            if name in same_file_defs or name not in symbol_map:
                continue
            rel, orig_name = symbol_map[name]
            loaded = load_file(rel)
            if loaded:
                node = _find_def_in_tree(loaded[0], orig_name)
                if node is not None:
                    record(rel, node, loaded[1])
        else:
            if base and base in module_map:
                rel = module_map[base]
                loaded = load_file(rel)
                if loaded:
                    node = _find_def_in_tree(loaded[0], name)
                    if node is not None:
                        record(rel, node, loaded[1])
                        continue
            if base == "self" and name in same_file_defs:
                continue
            if not name.startswith("__") and name not in _GENERIC_ATTRS:
                remaining_attrs.append((base, name))

    # Pass 2: object/wrapper attribute calls (`self.fs.write_user_file(...)`, `db.fetch_record(...)`)
    # matched against definitions in the local companion files imported by this module.
    for base, attr in remaining_attrs:
        if len(results) >= max_callees:
            break
        hint = (base or "").split(".")[-1] if base else None
        if hint in ("self", "cls"):
            hint = None
        ranked_files = sorted(
            imported_files,
            key=lambda p: (
                0 if (hint and hint.lower() in PurePosixPath(p).stem.lower()) else 1,
                -_shared_prefix(p, target_norm),
                p,
            ),
        )
        for rel in ranked_files:
            loaded = load_file(rel)
            if not loaded:
                continue
            node = _find_def_in_tree(loaded[0], attr, class_hint=hint)
            if node is not None:
                record(rel, node, loaded[1])
                break

    return results[:max_callees]


def render(
    entry: dict | None,
    callers: dict | None,
    max_chars: int = REPO_CONTEXT_CHARS,
    callees: list[dict] | None = None,
) -> str:
    """Prompt text for the entry point, 1-hop imported callees, and cross-file
    callers. Entry point and 1-hop callees come first so verbose callers do not
    crowd out helper implementations. `callers` None means the repository was
    not available, so nothing is said about callers; an empty result is
    reported as none found."""
    parts = []
    if entry:
        where = f"{entry['path']}:{entry['line']}" if entry.get("path") else f"line {entry['line']}"
        parts.append(f"Web framework entry point ({where}): {entry['text']}")
    if callees:
        shown_callees = callees[:MAX_CALLEES]
        parts.append(
            f"Callees imported from other files (signature and first lines; {len(shown_callees)} shown):"
        )
        for c in shown_callees:
            parts.append(f"  [{c['path']}]")
            parts += c["snippet"]
            parts.append("  ...|")
    if callers is not None:
        sites = callers.get("sites") or []
        if sites:
            shown = sites[:MAX_CALLERS]
            parts.append(f"Callers in other files of the repository ({callers['call_sites']} call sites in "
                         f"{callers['caller_files']} files; {len(shown)} shown):")
            for s in shown:
                parts.append(f"  [{s['path']}]")
                parts += s["snippet"]
                parts.append("  ...|")
        else:
            parts.append("Callers in other files of the repository: none found.")
    text = "\n".join(parts)
    return text if len(text) <= max_chars else text[: max_chars - 20].rstrip() + "\n  ...| (truncated)"
