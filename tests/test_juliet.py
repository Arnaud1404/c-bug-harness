"""The Juliet converter on hand-written cases that follow the layout of the
archive, without the 671 MB download."""

from __future__ import annotations

import hashlib
import json
import random
import zipfile

import pytest

from harness import castle, juliet

HEADER = """#ifndef _STD_TESTCASE_H
#define _STD_TESTCASE_H
#ifdef _WIN32
#define ALLOCA _alloca
#else
#define ALLOCA alloca
#endif
#include <stdio.h>
#include <stdlib.h>
#include "std_testcase_io.h"
#endif
"""
IO_HEADER = """#ifndef _STD_TESTCASE_IO_H
#define _STD_TESTCASE_IO_H
void printLine(const char * line);
void printIntLine(int number);
#endif
"""
IO = """#include <stdio.h>
#include "std_testcase.h"
void printLine (const char * line)
{
    printf("%s\\n", line); /* prints */
}
void printIntLine (int number)
{
    printf("%d\\n", number);
}
void good1() { }
void bad1() { }
"""
# Line 9 is the statement of the bug and line 8 a comment above it.
CASE = """/* TEMPLATE GENERATED TESTCASE FILE */
#include "std_testcase.h"
#ifndef OMITBAD
void CWE369_Divide__zero_01_bad()
{
    int data = 0;
    printLine("Calling the bad sink");
    /* POTENTIAL FLAW: divide by data */
    printIntLine(100 / data);
}
#endif /* OMITBAD */
#ifndef OMITGOOD
/* goodG2B uses the GoodSource */
static void goodG2B()
{
    int data = 7;
    printIntLine(100 / data);
}
static void goodB2G()
{
    int data = 0;
    if (data != 0)
    {
        printIntLine(100 / data);
    }
    else
    {
        printLine("Benign, fixed string");
    }
}
void CWE369_Divide__zero_01_good()
{
    goodG2B();
    goodB2G();
}
#endif /* OMITGOOD */
#ifdef INCLUDEMAIN
int main(int argc, char * argv[])
{
#ifndef OMITGOOD
    printLine("Calling good()...");
    CWE369_Divide__zero_01_good();
#endif /* OMITGOOD */
#ifndef OMITBAD
    printLine("Calling bad()...");
    CWE369_Divide__zero_01_bad();
#endif /* OMITBAD */
    return 0;
}
#endif
"""
SUPPORT = [HEADER, IO_HEADER, IO]


def converted(bad: bool, labels: tuple[int, ...] = (9,), seed: int = 0) -> tuple[str, list[int]]:
    return juliet.convert(CASE, SUPPORT, list(labels), bad, random.Random(seed))


@pytest.mark.parametrize("label", [8, 9])
def test_the_label_follows_its_statement(label):
    code, lines = converted(True, (label,))
    assert len(lines) == 1
    assert code.split("\n")[lines[0] - 1].strip() == "printIntLine(100 / data);"


def test_the_bad_version_holds_nothing_of_the_good_one():
    code, _ = converted(True)
    assert "data != 0" not in code and "data = 7" not in code
    assert code.count("int main(") == 1


def test_a_clean_program_keeps_one_correct_function_called_as_the_bad_one():
    seen = set()
    for seed in range(20):
        code, lines = converted(False, seed=seed)
        assert lines == []
        guarded = "data != 0" in code
        assert guarded != ("data = 7" in code)
        # Neither a wrapper nor a static function tells it from a bad program.
        assert "static" not in code
        assert code.count("void item_1()") == 1 and "item_2" not in code
        seen.add(guarded)
    assert seen == {True, False}


@pytest.mark.parametrize("bad", [True, False])
def test_no_telling_word_and_no_unused_support_code(bad):
    for seed in range(5):
        code, _ = converted(bad, seed=seed)
        assert not juliet.TELLING.search(code)
        assert "/*" not in code and "//" not in code and "Benign" not in code
        assert "OMIT" not in code and "INCLUDEMAIN" not in code and "std_testcase" not in code
        assert "ALLOCA" not in code and "_WIN32" not in code
        assert code.count("#include <stdio.h>") == 1


def test_a_support_function_that_nothing_calls_is_left_out():
    source = CASE.replace("printIntLine(100 / data);", "exit(100 / data);")
    code, _ = juliet.convert(source, SUPPORT, [9], True, random.Random(0))
    assert "printIntLine" not in code and "printLine" in code


def test_an_entry_point_with_code_of_its_own_stays():
    source = CASE.replace("    goodG2B();\n", "    int turn = 0;\n    goodG2B();\n")
    code, _ = juliet.convert(source, SUPPORT, [9], False, random.Random(0))
    assert "int turn = 0;" in code and "data = 7" in code and "data != 0" in code


def test_a_label_outside_the_program_is_an_error():
    with pytest.raises(ValueError, match="line 900"):
        converted(True, (900,))


def archive(path, cases: dict[str, str]) -> zipfile.ZipFile:
    with zipfile.ZipFile(path, "w") as out:
        for number, (name, text) in enumerate(cases.items(), start=1):
            root = f"{number}-v2.0.0"
            uri = f"src/testcases/{name.split('__')[0]}/{name}"
            location = {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 9}}}
            out.writestr(f"{root}/manifest.sarif",
                         json.dumps({"runs": [{"results": [{"locations": [location]}]}]}))
            out.writestr(f"{root}/{uri}", text)
            for support, body in zip(("std_testcase.h", "std_testcase_io.h", "io.c"), SUPPORT, strict=True):
                out.writestr(f"{root}/src/testcasesupport/{support}", body)
    return zipfile.ZipFile(path)


def case_text(name: str, number: int) -> str:
    return CASE.replace("CWE369_Divide__zero_01", name.removesuffix(".c")).replace("100 /", f"{number} /")


def test_cases_the_verifier_cannot_drive_are_left_out(tmp_path):
    names = ("CWE369_Divide__zero_01.c", "CWE369_Divide__int_rand_01.c", "CWE369_Divide__listen_socket_01.c",
             "CWE369_Divide__char_environment_01.c", "CWE369_Divide__char_file_01.c", "CWE369_Divide__w32_a_01.c",
             "CWE369_Divide__wchar_t_a_01.c", "CWE369_Divide__zero_12.c", "CWE369_Divide__zero_01.cpp",
             "CWE561_Dead_Code__a_01.c", "CWE369_Divide__operand_02.c")
    cases = {}
    for name in names:
        cases[name] = "int main(void) { return 0; }\n"
    with archive(tmp_path / "j.zip", cases) as opened:
        found = juliet.eligible(opened)
    assert list(found) == [369] and sorted(found[369]) == ["operand", "zero"]


def test_the_draw_is_fixed_and_keeps_the_sets_apart(tmp_path, monkeypatch):
    cases = {}
    for variant in ("a", "b", "c", "d"):
        for flow in range(1, 6):
            name = f"CWE369_Divide__{variant}_{flow:02}.c"
            cases[name] = case_text(name, len(cases) + 100)
    monkeypatch.setattr(juliet, "CWES", (369,))
    with archive(tmp_path / "j.zip", cases) as opened:
        tests = juliet.build(opened)
        assert juliet.build(opened) == tests
    variants: dict[str, set[str]] = {"calibration": set(), "test": set()}
    sizes = {}
    sources = set()
    programs = set()
    for test in tests:
        variants[test["set"]].add(test["source"].split("__")[1][0])
        key = (test["set"], test["vulnerable"])
        sizes[key] = sizes.get(key, 0) + 1
        sources.add(test["source"])
        programs.add(test["code"])
        assert test["id"].startswith("J369-")  # CASTLE IDs start with the CWE number
        assert bool(test["lines"]) == test["vulnerable"]
    assert sizes == {("calibration", True): 1, ("calibration", False): 1, ("test", True): 6, ("test", False): 4}
    assert len(variants["calibration"]) == 1 and len(variants["test"]) == 3
    assert not variants["calibration"] & variants["test"]
    assert len(sources) == len(programs) == 12


def test_a_program_already_drawn_is_skipped(tmp_path):
    cases = {}
    for index, number in enumerate((100, 100, 200), start=1):
        name = f"CWE369_Divide__v{index}_01.c"
        cases[name] = case_text(name, number)
    with archive(tmp_path / "j.zip", cases) as opened:
        paths = []
        for path in opened.namelist():
            if path.endswith("_01.c"):
                paths.append(path)
        drawn = juliet.pick(opened, paths, [True, True], set(), random.Random(0))
        assert [drawn[0]["source"], drawn[1]["source"]] == ["CWE369_Divide__v1_01.c", "CWE369_Divide__v3_01.c"]
        with pytest.raises(SystemExit, match="not enough different programs"):
            juliet.pick(opened, paths[:2], [True, True], set(), random.Random(0))


def test_relations_take_the_child_links_of_every_view(tmp_path, monkeypatch):
    page = """<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7"><Weaknesses>
    <Weakness ID="787" Name="Out-of-bounds Write"/>
    <Weakness ID="121" Name="Stack-based Buffer Overflow"><Related_Weaknesses>
      <Related_Weakness Nature="ChildOf" CWE_ID="787" View_ID="1000"/>
      <Related_Weakness Nature="ChildOf" CWE_ID="787" View_ID="699"/>
      <Related_Weakness Nature="CanPrecede" CWE_ID="416" View_ID="1000"/>
    </Related_Weaknesses></Weakness></Weaknesses></Weakness_Catalog>"""
    with zipfile.ZipFile(tmp_path / "cwe.zip", "w") as out:
        out.writestr("cwe.xml", page)
    monkeypatch.setattr(juliet, "CWES", (121, 787))
    with zipfile.ZipFile(tmp_path / "cwe.zip") as opened:
        table = juliet.relations(opened)
    assert table == {
        "121": {"name": "Stack-based Buffer Overflow", "parents": [{"787": "Out-of-bounds Write"}], "children": []},
        "787": {"name": "Out-of-bounds Write", "parents": [], "children": [{"121": "Stack-based Buffer Overflow"}]},
    }
    groups = castle.accepted_cwes({"cwes": table})
    assert 787 in groups[121] and 121 in groups[787]


def test_an_archive_with_another_checksum_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "set.zip"
    with zipfile.ZipFile(path, "w") as out:
        out.writestr("a", "b")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    lock = tmp_path / "datasets.lock"
    monkeypatch.setattr(juliet, "DATA", tmp_path)
    monkeypatch.setattr(juliet, "LOCK", lock)
    lock.write_text(f"# name url sha256\nset https://example.org/set.zip {digest}\n", encoding="utf-8")
    juliet.open_locked("set").close()
    lock.write_text(f"set https://example.org/set.zip {'0' * 64}\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="checksum"):
        juliet.open_locked("set")
    path.unlink()
    with pytest.raises(SystemExit, match="fetch-juliet"):
        juliet.open_locked("set")
