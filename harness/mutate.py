"""Generates a semantics-preserving mutated copy of CASTLE-C250 for contamination tests.

Applies two deterministic transformations by default (comment stripping is optional
via --strip-comments so the plain and mutated conditions do not differ on comments):
1. Prepends LINE_SHIFT blank lines (valid before #define _GNU_SOURCE and #include)
   and shifts every vulnerable line index in CASTLE-C250.json by +LINE_SHIFT.
2. Renames user-defined helper functions (excluding main) and simple parameter /
   local variable identifiers to fn_N / v_N while leaving comments, strings, char
   literals, preprocessor directives, macros, types, struct/union fields, and
   library symbols intact.

Output mirrors data/castle/datasets/ so CASTLE_DIR=<out> works with
harness.analyze, harness.run, and harness.score unchanged.

  python -m harness.mutate --out runs/mutated [--pilot | --ids 125-1 ...] [--strip-comments]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from harness import castle
from harness.run import select

LINE_SHIFT = 4

C_KEYWORDS: frozenset[str] = frozenset({
    "auto", "break", "case", "char", "const", "continue", "default", "do",
    "double", "else", "enum", "extern", "float", "for", "goto", "if",
    "inline", "int", "long", "register", "restrict", "return", "short",
    "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
    "unsigned", "void", "volatile", "while", "bool", "true", "false",
    "typeof", "alignas", "alignof", "constexpr", "nullptr", "static_assert",
    "thread_local",
})

TYPE_STARTERS: frozenset[str] = frozenset({
    "char", "const", "double", "enum", "float", "int", "long", "register",
    "short", "signed", "static", "struct", "union", "unsigned", "void",
    "volatile", "bool", "size_t", "ssize_t", "ptrdiff_t", "intptr_t",
    "uintptr_t", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t",
    "uint16_t", "uint32_t", "uint64_t", "FILE", "pid_t", "uid_t", "gid_t",
    "off_t", "time_t", "clock_t", "socklen_t", "pthread_t", "pthread_mutex_t",
    "DIR", "sqlite3", "sqlite3_stmt", "MYSQL", "MYSQL_RES", "MYSQL_ROW",
    "CURL", "CURLcode", "EVP_CIPHER_CTX", "EVP_MD_CTX", "EVP_PKEY", "SSL",
    "SSL_CTX", "BIGNUM", "RSA", "AES_KEY",
})

TYPE_QUALIFIERS: frozenset[str] = frozenset({
    "const", "volatile", "restrict", "static", "register", "inline", "signed",
    "unsigned", "short", "long",
})

STD_PROTECTED: frozenset[str] = frozenset({
    "main", "NULL", "EOF", "stdin", "stdout", "stderr", "errno", "optarg",
    "optind", "opterr", "optopt", "environ",
}) | C_KEYWORDS | TYPE_STARTERS

IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

TWO_CHAR_PUNCT: frozenset[str] = frozenset({
    "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||",
    "+=", "-=", "*=", "/=", "%=", "&=", "^=", "|=", "##",
})
THREE_CHAR_PUNCT: frozenset[str] = frozenset({"...", "<<=", ">>="})


def _scan_quoted(code: str, i: int, quote: str) -> int:
    n = len(code)
    i += 1
    while i < n:
        ch = code[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        i += 1
        if ch == quote:
            break
    return i


def _scan_line_comment(code: str, i: int) -> int:
    n = len(code)
    i += 2
    while i < n and code[i] != "\n":
        i += 1
    return i


def _scan_block_comment(code: str, i: int) -> int:
    n = len(code)
    i += 2
    while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"):
        i += 1
    return min(n, i + 2)


def tokenize(code: str) -> list[tuple[str, str]]:
    """Tokenize C source losslessly so joining token texts reproduces code."""
    tokens: list[tuple[str, str]] = []
    n = len(code)
    i = 0
    line_start = True
    while i < n:
        ch = code[i]
        if ch in " \t\r\n\f\v":
            start = i
            while i < n and code[i] in " \t\r\n\f\v":
                if code[i] == "\n":
                    line_start = True
                i += 1
            tokens.append(("ws", code[start:i]))
            continue
        if line_start and ch == "#":
            # Emit preprocessor segments, splitting out embedded comments so they get stripped.
            seg_start = i
            while i < n:
                c = code[i]
                if c == "\\" and i + 1 < n and code[i + 1] == "\n":
                    i += 2
                    continue
                if c == "\n":
                    break
                if c in ('"', "'"):
                    i = _scan_quoted(code, i, c)
                    continue
                if c == "/" and i + 1 < n and code[i + 1] == "/":
                    if i > seg_start:
                        tokens.append(("preproc", code[seg_start:i]))
                    end = _scan_line_comment(code, i)
                    tokens.append(("comment", code[i:end]))
                    i = end
                    seg_start = i
                    break
                if c == "/" and i + 1 < n and code[i + 1] == "*":
                    if i > seg_start:
                        tokens.append(("preproc", code[seg_start:i]))
                    end = _scan_block_comment(code, i)
                    tokens.append(("comment", code[i:end]))
                    i = end
                    seg_start = i
                    continue
                i += 1
            if i > seg_start:
                tokens.append(("preproc", code[seg_start:i]))
            line_start = False
            continue
        line_start = False
        if ch == "/" and i + 1 < n and code[i + 1] == "/":
            end = _scan_line_comment(code, i)
            tokens.append(("comment", code[i:end]))
            i = end
            continue
        if ch == "/" and i + 1 < n and code[i + 1] == "*":
            end = _scan_block_comment(code, i)
            tokens.append(("comment", code[i:end]))
            i = end
            continue
        if ch in ('"', "'"):
            kind = "string" if ch == '"' else "char"
            end = _scan_quoted(code, i, ch)
            tokens.append((kind, code[i:end]))
            i = end
            continue
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (code[i].isalnum() or code[i] == "_"):
                i += 1
            tokens.append(("ident", code[start:i]))
            continue
        if ch.isdigit():
            start = i
            i += 1
            while i < n and (code[i].isalnum() or code[i] in "._"):
                if code[i] in "eEpP" and i + 1 < n and code[i + 1] in "+-":
                    i += 2
                    continue
                i += 1
            tokens.append(("number", code[start:i]))
            continue
        if i + 3 <= n and code[i:i + 3] in THREE_CHAR_PUNCT:
            tokens.append(("punct", code[i:i + 3]))
            i += 3
            continue
        if i + 2 <= n and code[i:i + 2] in TWO_CHAR_PUNCT:
            tokens.append(("punct", code[i:i + 2]))
            i += 2
            continue
        tokens.append(("punct", ch))
        i += 1
    return tokens


def _match_delim(code_toks: list[tuple[str, str]], start: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for idx in range(start, len(code_toks)):
        text = code_toks[idx][1]
        if text == open_ch:
            depth += 1
        elif text == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    return -1


def _extract_param_names(code_toks: list[tuple[str, str]], open_idx: int, close_idx: int) -> list[str]:
    names: list[str] = []
    parts: list[list[tuple[str, str]]] = []
    current: list[tuple[str, str]] = []
    paren_depth = 0
    for idx in range(open_idx + 1, close_idx):
        tok = code_toks[idx]
        if tok[1] == "(":
            paren_depth += 1
            current.append(tok)
        elif tok[1] == ")":
            paren_depth -= 1
            current.append(tok)
        elif tok[1] == "," and paren_depth == 0:
            parts.append(current)
            current = []
        else:
            current.append(tok)
    if current:
        parts.append(current)
    for part in parts:
        if not part:
            continue
        if len(part) == 1 and part[0][1] in ("void", "..."):
            continue
        has_paren = False
        for tok in part:
            if tok[1] == "(":
                has_paren = True
                break
        if has_paren:
            continue
        # Strip trailing array brackets like argv[] or buf[16].
        end = len(part) - 1
        while end >= 0 and part[end][1] == "]":
            b_depth = 0
            while end >= 0:
                if part[end][1] == "]":
                    b_depth += 1
                elif part[end][1] == "[":
                    b_depth -= 1
                    if b_depth == 0:
                        end -= 1
                        break
                end -= 1
        if end >= 1 and part[end][0] == "ident":
            names.append(part[end][1])
    return names


def _parse_local_decl(code_toks: list[tuple[str, str]], start: int, known_types: set[str]) -> tuple[list[str], int]:
    """Parse a simple local variable declaration starting at `start`.

    Returns (declared_names, next_index_after_semicolon_or_start).
    """
    n = len(code_toks)
    i = start
    if i >= n:
        return [], start
    if code_toks[i][1] == "extern":
        return [], start
    saw_type = False
    while i < n:
        kind, text = code_toks[i]
        if text in TYPE_QUALIFIERS:
            if text in ("signed", "unsigned", "short", "long"):
                saw_type = True
            i += 1
            continue
        if text in ("struct", "union", "enum"):
            saw_type = True
            i += 1
            if i < n and code_toks[i][0] == "ident":
                i += 1
            if i < n and code_toks[i][1] == "{":
                return [], start
            continue
        if kind == "ident" and (text in TYPE_STARTERS or text in known_types):
            saw_type = True
            i += 1
            continue
        break
    if not saw_type or i >= n:
        return [], start
    names: list[str] = []
    while i < n:
        while i < n and (code_toks[i][1] == "*" or code_toks[i][1] in TYPE_QUALIFIERS):
            i += 1
        if i >= n or code_toks[i][0] != "ident":
            return [], start
        cand = code_toks[i][1]
        i += 1
        while i < n and code_toks[i][1] == "[":
            close_b = _match_delim(code_toks, i, "[", "]")
            if close_b == -1:
                return [], start
            i = close_b + 1
        if i >= n:
            return [], start
        sep = code_toks[i][1]
        if sep not in ("=", ",", ";"):
            return [], start
        names.append(cand)
        if sep == "=":
            i += 1
            p_depth = 0
            b_depth = 0
            c_depth = 0
            while i < n:
                t = code_toks[i][1]
                if t == "(":
                    p_depth += 1
                elif t == ")":
                    p_depth -= 1
                elif t == "[":
                    b_depth += 1
                elif t == "]":
                    b_depth -= 1
                elif t == "{":
                    c_depth += 1
                elif t == "}":
                    c_depth -= 1
                elif t in (",", ";") and p_depth == 0 and b_depth == 0 and c_depth == 0:
                    break
                i += 1
            if i >= n:
                return [], start
            sep = code_toks[i][1]
        if sep == ",":
            i += 1
            continue
        if sep == ";":
            return names, i + 1
        return [], start
    return [], start


def _collect_renames(tokens: list[tuple[str, str]]) -> dict[str, str]:
    protected: set[str] = set(STD_PROTECTED)
    known_types: set[str] = set()
    existing_idents: set[str] = set()
    code_toks: list[tuple[str, str]] = []

    for kind, text in tokens:
        if kind == "preproc":
            # Never rename any identifier referenced in a preprocessor directive.
            for match in IDENT_RE.finditer(text):
                protected.add(match.group(0))
                existing_idents.add(match.group(0))
            continue
        if kind in ("ws", "comment"):
            continue
        code_toks.append((kind, text))
        if kind == "ident":
            existing_idents.add(text)
            if text.startswith("_") or (len(text) > 1 and text.isupper()):
                protected.add(text)

    # Pass 1: collect struct/union/enum tags, member/enum names, typedef names,
    # member accesses (.x / ->x), goto labels, and user-defined functions.
    n = len(code_toks)
    scope_stack: list[str] = []
    func_param_ranges: list[tuple[int, int]] = []
    user_funcs: list[str] = []
    user_func_set: set[str] = set()
    in_typedef = False
    typedef_depth = 0

    i = 0
    while i < n:
        kind, text = code_toks[i]
        if text == "typedef" and not scope_stack:
            in_typedef = True
            typedef_depth = 0
            i += 1
            continue
        if text in ("struct", "union", "enum"):
            tag_kind = "enum" if text == "enum" else "record"
            if i + 1 < n and code_toks[i + 1][0] == "ident":
                protected.add(code_toks[i + 1][1])
                if i + 2 < n and code_toks[i + 2][1] == "{":
                    scope_stack.append(tag_kind)
                    if in_typedef:
                        typedef_depth += 1
                    i += 3
                    continue
            elif i + 1 < n and code_toks[i + 1][1] == "{":
                scope_stack.append(tag_kind)
                if in_typedef:
                    typedef_depth += 1
                i += 2
                continue
            i += 1
            continue
        if text == "{":
            scope_stack.append("block")
            if in_typedef:
                typedef_depth += 1
            i += 1
            continue
        if text == "}":
            if scope_stack:
                scope_stack.pop()
            if in_typedef and typedef_depth > 0:
                typedef_depth -= 1
            i += 1
            continue
        if in_typedef and typedef_depth == 0 and text == ";":
            if i > 0 and code_toks[i - 1][0] == "ident":
                tname = code_toks[i - 1][1]
                protected.add(tname)
                known_types.add(tname)
            in_typedef = False
            i += 1
            continue
        if scope_stack and scope_stack[-1] in ("record", "enum"):
            if kind == "ident":
                protected.add(text)
            i += 1
            continue
        if text in (".", "->", "goto") and i + 1 < n and code_toks[i + 1][0] == "ident":
            protected.add(code_toks[i + 1][1])
            i += 2
            continue
        # Detect top-level function definitions: <ident>(...) {
        if not scope_stack and kind == "ident" and i + 1 < n and code_toks[i + 1][1] == "(":
            close_p = _match_delim(code_toks, i + 1, "(", ")")
            if close_p != -1 and close_p + 1 < n and code_toks[close_p + 1][1] == "{":
                func_param_ranges.append((i + 1, close_p))
                if text not in protected and text not in user_func_set:
                    user_funcs.append(text)
                    user_func_set.add(text)
        i += 1

    # Any non-user-defined identifier called as fn(...) is an external/library symbol.
    for idx in range(n - 1):
        if code_toks[idx][0] == "ident" and code_toks[idx + 1][1] == "(":
            callee = code_toks[idx][1]
            if callee not in user_func_set:
                protected.add(callee)

    # Pass 2: collect parameter names and simple local variable declarations.
    candidate_vars: list[str] = []
    candidate_var_set: set[str] = set()
    for open_p, close_p in func_param_ranges:
        for pname in _extract_param_names(code_toks, open_p, close_p):
            if pname not in candidate_var_set:
                candidate_vars.append(pname)
                candidate_var_set.add(pname)

    scope_stack = []
    i = 0
    while i < n:
        kind, text = code_toks[i]
        if text in ("struct", "union", "enum"):
            tag_kind = "enum" if text == "enum" else "record"
            if i + 1 < n and code_toks[i + 1][0] == "ident" and i + 2 < n and code_toks[i + 2][1] == "{":
                scope_stack.append(tag_kind)
                i += 3
                continue
            if i + 1 < n and code_toks[i + 1][1] == "{":
                scope_stack.append(tag_kind)
                i += 2
                continue
        if text == "{":
            scope_stack.append("block")
            i += 1
            continue
        if text == "}":
            if scope_stack:
                scope_stack.pop()
            i += 1
            continue
        in_func_body = bool(scope_stack) and scope_stack[-1] == "block"
        if in_func_body:
            prev_text = code_toks[i - 1][1] if i > 0 else ""
            is_stmt_start = prev_text in ("{", ";", "}") or (
                prev_text == "(" and i >= 2 and code_toks[i - 2][1] == "for"
            )
            if is_stmt_start:
                declared, next_i = _parse_local_decl(code_toks, i, known_types)
                if declared:
                    for vname in declared:
                        if vname not in candidate_var_set:
                            candidate_vars.append(vname)
                            candidate_var_set.add(vname)
                    i = next_i
                    continue
        i += 1

    # Build deterministic collision-free rename map.
    rename_map: dict[str, str] = {}
    used = set(existing_idents)
    fn_idx = 1
    for fname in user_funcs:
        if fname in protected:
            continue
        new_name = f"fn_{fn_idx}"
        while new_name in used:
            fn_idx += 1
            new_name = f"fn_{fn_idx}"
        rename_map[fname] = new_name
        used.add(new_name)
        fn_idx += 1

    var_idx = 1
    for vname in candidate_vars:
        if vname in protected or vname in user_func_set or vname in known_types:
            continue
        new_name = f"v_{var_idx}"
        while new_name in used:
            var_idx += 1
            new_name = f"v_{var_idx}"
        rename_map[vname] = new_name
        used.add(new_name)
        var_idx += 1

    return rename_map


def mutate_code(code: str, line_shift: int = LINE_SHIFT, strip_comments: bool = False) -> str:
    """Rename user functions/locals and shift lines, preserving comments by default."""
    tokens = tokenize(code)
    rename_map = _collect_renames(tokens)
    out: list[str] = []
    if line_shift > 0:
        out.append("\n" * line_shift)
    prev_code_text = ""
    for kind, text in tokens:
        if kind == "comment":
            if strip_comments:
                newlines = text.count("\n")
                if newlines > 0:
                    out.append("\n" * newlines)
                elif text.startswith("/*"):
                    out.append(" ")
            else:
                out.append(text)
            continue
        if kind == "ident":
            if text in rename_map and prev_code_text not in (".", "->", "struct", "union", "enum", "goto"):
                out.append(rename_map[text])
            else:
                out.append(text)
            prev_code_text = text
            continue
        out.append(text)
        if kind not in ("ws", "preproc"):
            prev_code_text = text
    return "".join(out)


def mutate_test(test: dict, line_shift: int = LINE_SHIFT, strip_comments: bool = False) -> dict:
    """Return a mutated copy of a single CASTLE-C250 test entry."""
    mutated = dict(test)
    mutated["code"] = mutate_code(test["code"], line_shift=line_shift, strip_comments=strip_comments)
    if test["vulnerable"]:
        shifted_lines = []
        for line in test["lines"]:
            shifted_lines.append(line + line_shift)
        mutated["lines"] = shifted_lines
    else:
        mutated["lines"] = []
    mutated["line_count"] = len(mutated["code"].split("\n"))
    return mutated


def mutate_dataset(dataset: dict, tests: list[dict], out_dir: Path,
                   line_shift: int = LINE_SHIFT, strip_comments: bool = False) -> dict:
    """Write a mutated CASTLE dataset mirror under out_dir/datasets/."""
    datasets_dir = out_dir / "datasets"
    src_dir = datasets_dir / "CASTLE-C250"
    src_dir.mkdir(parents=True, exist_ok=True)
    mutated_tests = []
    vuln_count = 0
    non_vuln_count = 0
    for test in tests:
        m = mutate_test(test, line_shift=line_shift, strip_comments=strip_comments)
        mutated_tests.append(m)
        if m["vulnerable"]:
            vuln_count += 1
        else:
            non_vuln_count += 1
        with open(src_dir / m["name"], "w", encoding="utf-8", newline="\n") as f:
            f.write(m["code"])
    mutated_dataset = dict(dataset)
    mutated_dataset["tests"] = mutated_tests
    mutated_dataset["test_count"] = len(mutated_tests)
    mutated_dataset["vulnerable_count"] = vuln_count
    mutated_dataset["non_vulnerable_count"] = non_vuln_count
    with open(datasets_dir / "CASTLE-C250.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(mutated_dataset, f, indent=2)
    return mutated_dataset


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--ids", nargs="*", default=[])
    parser.add_argument("--strip-comments", action="store_true")
    args = parser.parse_args()
    castle.require_pinned()
    dataset = castle.load()
    tests = select(dataset["tests"], args.pilot, args.ids)
    mutated = mutate_dataset(dataset, tests, args.out, strip_comments=args.strip_comments)
    print(f"wrote {len(mutated['tests'])} mutated programs to {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
