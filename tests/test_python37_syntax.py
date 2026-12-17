#!/usr/bin/env python3
"""Guard the Debian 10 / Python 3.7 syntax and API floor.

``ast.parse(..., feature_version=(3, 7))`` is not enough on Python
3.12+: its new f-string tokenizer accepts reused quotes and backslashes
inside f-string expressions before the grammar-version check can object.
This test therefore also inspects the 3.12 f-string tokens.  On older
interpreters, compiling each file is itself the relevant check.

This is a syntax guard, not a substitute for compiling on a real Python
3.7 interpreter: it deliberately covers the grammar version plus the
known 3.12 f-string tokeniser differences, and says nothing about
standard-library APIs added after 3.7; the known ones are
checked by name below, and compiling/running on a real 3.7
interpreter is the proof that matters.
"""
import ast
import io
from pathlib import Path
import re
import tokenize
import unittest

ROOT = Path(__file__).resolve().parent.parent
DELIMITER = re.compile(r"^[A-Za-z]*('''|\"\"\"|'|\")")


def _delimiter(token):
    match = DELIMITER.match(token)
    return match.group(1) if match else None


def fstring_problems(source, filename="<source>"):
    """3.12-only f-string forms that Python 3.7 rejects."""
    if not hasattr(tokenize, "FSTRING_START"):
        return []
    problems = []
    stack = []
    tokens = tokenize.generate_tokens(io.StringIO(source).readline)
    for tok in tokens:
        if tok.type == tokenize.FSTRING_START:
            delimiter = _delimiter(tok.string)
            for outer in stack:
                if delimiter and delimiter.startswith(outer):
                    problems.append(
                        "%s:%d: f-string reuses its %s quote in an "
                        "expression" % (filename, tok.start[0], outer))
            stack.append(delimiter)
        elif tok.type == tokenize.FSTRING_END:
            if stack:
                stack.pop()
        elif stack and tok.type == tokenize.STRING:
            for outer in stack:
                # Not only the delimiter: 3.7 also rejects the outer
                # quote inside a differently-quoted nested string,
                # e.g. an apostrophe in f'{t("job's")}'.
                if outer and outer in tok.string:
                    problems.append(
                        "%s:%d: f-string reuses its %s quote in an "
                        "expression" % (filename, tok.start[0], outer))
            if "\\" in tok.string:
                problems.append(
                    "%s:%d: backslash in an f-string expression"
                    % (filename, tok.start[0]))
        elif stack and tok.type == tokenize.COMMENT:
            problems.append("%s:%d: comment in an f-string"
                            % (filename, tok.start[0]))
        elif (stack and tok.type in (tokenize.NL, tokenize.NEWLINE)
              and any(len(outer) == 1 for outer in stack if outer)):
            problems.append(
                "%s:%d: single-quoted f-string spans lines"
                % (filename, tok.start[0]))
    return problems


def source_problems(source, filename="<source>"):
    problems = []
    try:
        compile(source, filename, "exec", dont_inherit=True)
        ast.parse(source, filename=filename, feature_version=(3, 7))
    except SyntaxError as exc:
        problems.append("%s:%s: %s" % (filename, exc.lineno, exc.msg))
        return problems
    problems = fstring_problems(source, filename)
    tree = ast.parse(source, filename=filename)
    guarded = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Try):
            for child in ast.walk(node):
                guarded.add(id(child))
    for node in ast.walk(tree):
        # Walrus (3.8), match (3.10) and the 3.9 string methods are
        # exactly the forms that once broke the oldest supported OS.
        if node.__class__.__name__ in ("NamedExpr", "Match"):
            problems.append("%s:%d: %s needs a newer Python than 3.7"
                            % (filename, node.lineno,
                               node.__class__.__name__))
        if isinstance(node, ast.Attribute) and node.attr in (
                "removeprefix", "removesuffix"):
            problems.append("%s:%d: str.%s needs Python 3.9"
                            % (filename, node.lineno, node.attr))
        if isinstance(node, ast.Import) and id(node) not in guarded:
            for alias in node.names:
                if alias.name == "zoneinfo":
                    problems.append(
                        "%s:%d: unconditional zoneinfo import needs "
                        "Python 3.9" % (filename, node.lineno))
    return problems


class Python37Syntax(unittest.TestCase):
    def test_guard_catches_the_312_fstring_forms(self):
        if not hasattr(tokenize, "FSTRING_START"):
            self.skipTest("the running interpreter rejects these itself")
        bad = [
            "x = f'{t('same quote')}'\n",
            'x = f"{t("same quote")}"\n',
            "x = f'{d[\"a\\n\"]}'\n",
            "x = f'{t(\"job's\")}'\n",
        ]
        for source in bad:
            self.assertTrue(source_problems(source), source)
        good = [
            "x = f'{t(\"different quote\")}'\n",
            "x = f'''{t('single in triple')}'''\n",
        ]
        for source in good:
            self.assertEqual(source_problems(source), [], source)

    def test_every_python_file(self):
        problems = []
        for path in sorted(ROOT.rglob("*.py")):
            if ".git" in path.parts or "__pycache__" in path.parts:
                continue
            problems += source_problems(
                path.read_text(encoding="utf-8"),
                str(path.relative_to(ROOT)))
        self.assertEqual(problems, [], "\n" + "\n".join(problems))


if __name__ == "__main__":
    unittest.main()
