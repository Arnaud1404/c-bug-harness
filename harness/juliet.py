"""Turns NIST Juliet C/C++ 1.3.1 into single-file programs in the JSON format of
CASTLE, for the test of docs/no-checker-plan.md.

A Juliet case holds a bad and a good version of one program. Each program
written here keeps one of the two, without comments, without names that tell
which one it is, and with the support functions it uses. The label line follows
its statement. The draw, with its calibration and test sets, depends only on
the pinned archives and on SEED.

  scripts/fetch-juliet.sh
  python -m harness.juliet [--out data/juliet/converted]
  CASTLE_DIR=data/juliet/converted python -m harness.run ...
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
import xml.etree.ElementTree as ElementTree
import zipfile
from pathlib import Path

from harness import castle
from harness.mutate import tokenize

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "juliet"
LOCK = ROOT / "datasets.lock"

SEED = 0
BAD_PER_CWE = 6
GOOD_PER_CWE = 4
CWES = (78, 121, 122, 124, 126, 127, 134, 190, 191, 194, 195, 197, 252, 253, 369, 400, 401, 415, 416, 457, 476,
        590, 617, 680, 690, 835)
# CWE-835 has 6 cases in all: the test set takes them, so it has no calibration program.
NO_CALIBRATION = (835,)

CASE_FILE = re.compile(r"CWE(\d+)_(.+?)__(.+)_(\d\d)\.c")
# The verifier controls the arguments and standard input only, and the image is Linux.
OUT_OF_REACH = re.compile(r"w32|wchar_t|socket|_file|environment|(^|_)rand(_|$)")
RANDOM_FLOW = "12"  # the flow variant whose path depends on rand()

DEFINED = {"INCLUDEMAIN": True, "_WIN32": False, "__cplusplus": False,
           "_STD_TESTCASE_H": False, "_STD_TESTCASE_IO_H": False}
DIRECTIVE = re.compile(r"\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b\s*(\w*)")
LOCAL_INCLUDE = re.compile(r'\s*#\s*include\s*"')
DEFINE = re.compile(r"\s*#\s*define\s+(\w+)")
STUB = re.compile(r"void (good|bad)\d\(\)\s*\{\s*\}")
TELLING = re.compile(r"good|bad|cwe|g2b|b2g", re.IGNORECASE)
WORD = re.compile(r"[A-Za-z_]\w*")

# A line of source and its number in the original case file, 0 for support code.
Line = tuple[str, int]


def locked(name: str) -> tuple[Path, str]:
    """Where scripts/fetch-juliet.sh puts an archive, and its checksum."""
    for raw in LOCK.read_text(encoding="utf-8").splitlines():
        fields = raw.split()
        if fields and fields[0] == name:
            return DATA / fields[1].rsplit("/", 1)[1], fields[2]
    raise SystemExit(f"{name} is not in {LOCK.name}")


def open_locked(name: str) -> zipfile.ZipFile:
    path, expected = locked(name)
    if not path.is_file():
        raise SystemExit(f"{path} is missing: run scripts/fetch-juliet.sh")
    with path.open("rb") as handle:
        found = hashlib.file_digest(handle, "sha256").hexdigest()
    if found != expected:
        raise SystemExit(f"{path} has checksum {found}, not the one of {LOCK.name}")
    return zipfile.ZipFile(path)


def source_lines(text: str, numbered: bool) -> list[Line]:
    """The lines of a file without its comments, which keep their line breaks."""
    kept = []
    for kind, token in tokenize(text.replace("\r", "")):
        kept.append("\n" * token.count("\n") + " " if kind == "comment" else token)
    out = []
    for number, line in enumerate("".join(kept).split("\n"), start=1):
        out.append((line.rstrip(), number if numbered else 0))
    return out


def resolve(lines: list[Line], defined: dict[str, bool]) -> list[Line]:
    """Applies the #ifdef and #ifndef on the macros of defined and deletes what
    they exclude. Other conditionals stay for the compiler."""
    stack: list[list[bool]] = []  # [decided here, branch kept]
    out = []
    for line, number in lines:
        live = True
        for _, kept in stack:
            live = live and kept
        match = DIRECTIVE.match(line)
        if not match:
            if live:
                out.append((line, number))
            continue
        word, macro = match.groups()
        if word in ("ifdef", "ifndef", "if"):
            decided = word != "if" and macro in defined
            stack.append([decided, defined[macro] == (word == "ifdef") if decided else True])
            if live and not decided:
                out.append((line, number))
            continue
        decided = stack[-1][0]
        if decided and word == "elif":
            raise ValueError(f"#elif after a decided #{word}")
        if decided and word == "else":
            stack[-1][1] = not stack[-1][1]
        if word == "endif":
            stack.pop()
        if live and not decided:
            out.append((line, number))
    if stack:
        raise ValueError("unbalanced conditionals")
    return out


def split_units(lines: list[Line]) -> list[list[Line]]:
    """Top-level pieces of a file: a directive, a declaration or a function."""
    units: list[list[Line]] = []
    current: list[Line] = []
    depth = 0
    for line, number in lines:
        if not line.strip():
            continue
        if not current and line.lstrip().startswith("#"):
            units.append([(line, number)])
            continue
        current.append((line, number))
        for kind, token in tokenize(line):
            if kind == "punct" and token == "{":
                depth += 1
            elif kind == "punct" and token == "}":
                depth -= 1
        if depth == 0 and line.rstrip().endswith((";", "}")):
            units.append(current)
            current = []
    if current:
        raise ValueError("a declaration has no end")
    return units


def unit_text(unit: list[Line]) -> str:
    lines = []
    for line, _ in unit:
        lines.append(line)
    return "\n".join(lines)


def declared(unit: list[Line]) -> str:
    """The name a unit declares, or "" for a directive that must stay."""
    text = unit_text(unit)
    if text.lstrip().startswith("#"):
        match = DEFINE.match(text)
        return match.group(1) if match else ""
    if text.lstrip().startswith("typedef"):
        return WORD.findall(text)[-1]
    head = re.split(r"[({=;\[]", text, maxsplit=1)[0]
    names = WORD.findall(head)
    return names[-1] if names else ""


def reachable(units: list[list[Line]]) -> list[list[Line]]:
    """The units that main needs, in their order, with the directives."""
    words = []
    names = []
    for unit in units:
        found = set()
        for kind, token in tokenize(unit_text(unit)):
            if kind == "ident":
                found.add(token)
            elif kind == "preproc":
                found.update(WORD.findall(token))
        words.append(found)
        names.append(declared(unit))
    wanted = {"main"}
    kept: set[int] = set()
    grown = True
    while grown:
        grown = False
        for index, name in enumerate(names):
            if index not in kept and (not name or name in wanted):
                kept.add(index)
                wanted |= words[index]
                grown = True
    out = []
    for index, unit in enumerate(units):
        if index in kept:
            out.append(unit)
    return out


def replaced(unit: list[Line], pattern: str, new: str) -> list[Line]:
    out = []
    for line, number in unit:
        out.append((re.sub(pattern, new, line), number))
    return out


def keep_one_good(units: list[list[Line]], entry: str, rng: random.Random) -> list[list[Line]]:
    """entry() only calls the correct versions of the program, one per way to
    fix the bug. main calls one of them instead, as it calls the bad version, so
    that neither the length nor a wrapper around a static function tells a clean
    program. An entry() that holds code of its own stays."""
    calls = []
    for unit in units:
        if declared(unit) != entry or "{" not in unit_text(unit):
            continue
        for line, _ in unit[1:]:
            match = re.fullmatch(r"\s*(good\w*)\(\);", line)
            if match:
                calls.append(match.group(1))
            elif line.strip() not in ("{", "}"):
                return units
    if not calls:
        return units
    chosen = rng.choice(calls)
    out = []
    for unit in units:
        if declared(unit) == "main":
            unit = replaced(unit, rf"\b{entry}\b", chosen)
        elif declared(unit) == chosen:
            unit = replaced(unit, r"^static ", "")
        out.append(unit)
    return out


def neutral(text: str) -> str:
    """Replaces the names and the words of strings that tell the version."""
    names: dict[str, str] = {}
    out = []

    def rename(match: re.Match) -> str:
        word = match.group(0)
        if not TELLING.search(word):
            return word
        return names.setdefault(word, f"item_{len(names) + 1}")

    for kind, token in tokenize(text):
        if kind == "string":
            token = token.replace("Benign, fixed string", "Some string")
            token = re.sub(r"[A-Za-z]+", lambda m: "test" if TELLING.search(m.group(0)) else m.group(0), token)
        elif kind in ("ident", "preproc"):
            token = WORD.sub(rename, token)
        out.append(token)
    return "".join(out)


def convert(case: str, support: list[str], labels: list[int], bad: bool, rng: random.Random) -> tuple[str, list[int]]:
    """The bad or good version of a case as one program, and the lines of its
    bug. support holds std_testcase.h, std_testcase_io.h and io.c."""
    defined = {**DEFINED, "OMITBAD": not bad, "OMITGOOD": bad}
    units = []
    for text in support:
        for unit in split_units(resolve(source_lines(text, numbered=False), defined)):
            if not STUB.fullmatch(unit_text(unit).strip()):
                units.append(unit)
    own = split_units(resolve(source_lines(case, numbered=True), defined))
    if not bad:
        entry = re.search(r"\b(CWE\w+_good)\s*\(", case)
        if entry is None:
            raise ValueError("no good entry point")
        own = keep_one_good(own, entry.group(1), rng)
    includes = set()
    lines: list[Line] = []
    for unit in reachable(units + own):
        text = unit_text(unit).strip()
        if LOCAL_INCLUDE.match(text):
            continue
        if re.match(r"#\s*include", text):
            header = re.sub(r"\s+", "", text)
            if header in includes:
                continue
            includes.add(header)
        lines.extend(unit)
    found = []
    if bad:
        for label in labels:
            # A label on a comment names the statement that follows it.
            for index, (_, number) in enumerate(lines, start=1):
                if number >= label:
                    found.append(index)
                    break
            else:
                raise ValueError(f"line {label} is not in the program")
    return neutral(unit_text(lines)) + "\n", found


def eligible(archive: zipfile.ZipFile) -> dict[int, dict[str, list[str]]]:
    """CWE -> functional variant -> the paths of its cases."""
    by_case: dict[str, list[str]] = {}
    for path in archive.namelist():
        if "/testcases/" in path and path.endswith((".c", ".cpp")):
            by_case.setdefault(path.split("/", 1)[0], []).append(path)
    out: dict[int, dict[str, list[str]]] = {}
    for paths in by_case.values():
        match = CASE_FILE.fullmatch(paths[0].rsplit("/", 1)[1])
        if len(paths) != 1 or not match or int(match.group(1)) not in CWES:
            continue
        if OUT_OF_REACH.search(match.group(3)) or match.group(4) == RANDOM_FLOW:
            continue
        out.setdefault(int(match.group(1)), {}).setdefault(match.group(3), []).append(paths[0])
    for variants in out.values():
        for cases in variants.values():
            cases.sort()
    return out


def queues(variants: dict[str, list[str]], calibrate: bool, rng: random.Random) -> tuple[list[str], list[str]]:
    """The cases of one CWE in the order they are tried, for the calibration
    set and for the test set. The calibration has one functional variant to
    itself. The test set goes round the others, one case of each per turn."""
    order = sorted(variants)
    rng.shuffle(order)
    calibration = []
    if calibrate:
        calibration = list(variants[order.pop()])
        rng.shuffle(calibration)
    left = []
    for name in order:
        cases = list(variants[name])
        rng.shuffle(cases)
        left.append(cases)
    turns = []
    while left:
        remaining = []
        for cases in left:
            turns.append(cases.pop())
            if cases:
                remaining.append(cases)
        left = remaining
    return calibration, turns


def relations(archive: zipfile.ZipFile) -> dict[str, dict]:
    """The CWE table of CASTLE for CWES. CASTLE lists the ChildOf links of every
    view: on the pinned release this rule gives its 25 entries exactly."""
    root = ElementTree.fromstring(archive.read(archive.namelist()[0]))
    space = {"c": root.tag[1:].split("}")[0]}
    names = {}
    links = set()
    for weakness in root.iterfind(".//c:Weakness", space):
        names[int(weakness.get("ID", "0"))] = weakness.get("Name", "")
        for related in weakness.iterfind("c:Related_Weaknesses/c:Related_Weakness", space):
            if related.get("Nature") == "ChildOf":
                links.add((int(weakness.get("ID", "0")), int(related.get("CWE_ID", "0"))))
    table: dict[str, dict] = {}
    for cwe in CWES:
        table[str(cwe)] = {"name": names[cwe], "parents": [], "children": []}
    for child, parent in sorted(links):
        if child in CWES:
            table[str(child)]["parents"].append({str(parent): names.get(parent, "")})
        if parent in CWES:
            table[str(parent)]["children"].append({str(child): names.get(child, "")})
    return table


def read_case(archive: zipfile.ZipFile, path: str) -> tuple[str, list[str], list[int]]:
    case = path.split("/", 1)[0]
    support = []
    for name in ("std_testcase.h", "std_testcase_io.h", "io.c"):
        support.append(archive.read(f"{case}/src/testcasesupport/{name}").decode("latin-1"))
    labels = []
    for result in json.loads(archive.read(f"{case}/manifest.sarif"))["runs"][0]["results"]:
        for location in result["locations"]:
            place = location["physicalLocation"]
            if path.endswith(place["artifactLocation"]["uri"]):
                labels.append(place["region"]["startLine"])
    if not labels:
        raise ValueError("no label in the case file")
    return archive.read(path).decode("latin-1"), support, labels


def pick(archive: zipfile.ZipFile, cases: list[str], versions: list[bool], seen: set[str],
         rng: random.Random) -> list[dict]:
    """One new program per entry of versions (True for bad), from the cases in
    order. A program already drawn is skipped: variants of one CWE can share
    their good version. A case serves twice, once per version, only when none is left."""
    waiting = list(cases)
    reused = False
    out = []
    for bad in versions:
        while True:
            if not waiting:
                if reused:
                    raise SystemExit(f"not enough different programs near {cases[0]}")
                waiting = list(cases)
                reused = True
            path = waiting.pop(0)
            try:
                case, support, labels = read_case(archive, path)
                code, lines = convert(case, support, labels, bad, rng)
            except ValueError as exc:
                raise SystemExit(f"{path}: {exc}") from exc
            if code not in seen:
                break
        seen.add(code)
        out.append({"vulnerable": bad, "lines": lines, "source": path.rsplit("/", 1)[1], "code": code})
    return out


def build(archive: zipfile.ZipFile) -> list[dict]:
    pool = eligible(archive)
    rng = random.Random(SEED)
    tests = []
    seen: set[str] = set()
    for cwe in CWES:
        calibration, turns = queues(pool[cwe], cwe not in NO_CALIBRATION, rng)
        groups = [("test", turns, [True] * BAD_PER_CWE + [False] * GOOD_PER_CWE)]
        if calibration:
            groups.insert(0, ("calibration", calibration, [True, False]))
        number = 0
        for group, cases, versions in groups:
            for program in pick(archive, cases, versions, seen, rng):
                number += 1
                name = f"JULIET-{cwe}-{number}.c"
                command = f"gcc {name} -o JULIET-{cwe}-{number}"
                if "<math.h>" in program["code"]:
                    command += " -lm"
                tests.append({"id": f"J{cwe}-{number}", "name": name, "compile": command, "cwe": cwe,
                              "set": group, **program})
    return tests


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=DATA / "converted")
    args = parser.parse_args()
    # llm-warnings sends the prompt of CASTLE, so the converted set carries it.
    castle.require_pinned()
    prompt = castle.load()["prompt"]
    with open_locked("cwe-4.16") as archive:
        table = relations(archive)
    with open_locked("juliet-1.3.1") as archive:
        tests = build(archive)
    dataset = {"dataset": castle.JULIET_NAME, "prompt": prompt, "cwes": table, "tests": tests}
    content = (json.dumps(dataset, indent=1) + "\n").encode("ascii")
    out = args.out / "datasets" / castle.dataset_path().name
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    print(f"{len(tests)} programs in {out}, sha256 {digest}")
    if digest != castle.JULIET_SHA256:
        print("not the pinned set: castle.JULIET_SHA256 differs", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
