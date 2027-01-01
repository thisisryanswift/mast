#!/usr/bin/env bash
# Keep secrets out of test logs (CODING_STANDARDS.md section 3.3): a failing `assert_eq!` or
# `assert_ne!` prints both operands, and `panic!` prints what it formats. Refuses those macros in
# crates/*/tests when they would print a secret-bearing value.
#
# Compare with `assert!(a == b, "static message")` instead, or reduce the value first
# (`.is_some()`, `.len()`). `// redaction:allow` in or right above the macro exempts it; say why.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

python3 - <<'PY'
import re
import sys
from pathlib import Path

ALLOW = "redaction:allow"

# Values MAST mints or unwraps: whatever one is compared with, a failure prints a live secret.
MINTED = r"set[_-]cookie|(?:\w+_)?vault_key|plaintext_token|recovery_(?:secret_)?key|(?:vault_)?master_password"
# Values a test hands to MAST and a mock upstream gets back. Comparing one with a literal prints
# only what the test file already says.
SUPPLIED = r"(?:proxy_)?authorization|client_secret"
minted_re = re.compile(rf"\b(?:{MINTED})\b", re.I)
supplied_re = re.compile(rf"\b(?:{SUPPLIED})\b", re.I)

macro_re = re.compile(r"\b(assert_eq|assert_ne|panic)!\s*([(\[{])")
literal_re = re.compile(r'b?r?(#*)"(?:\\.|[^"\\])*"\1', re.S)
# Made of nothing but text and constants, so as good as a literal.
constant_re = re.compile(r'format!\(\s*"(?:\\.|\{[A-Z][A-Z0-9_]*\}|[^"\\{}])*"\s*\)', re.S)
# Comments, strings and character literals, which may hold brackets, commas and quotes.
token_re = re.compile(
    r"""//[^\n]*|/\*.*?\*/|b?r(#+)".*?"\1|b?r"[^"]*"|b?"(?:\\.|[^"\\])*"|b?'(?:\\[^\n]{1,8}?|[^\\'\n])'""",
    re.S,
)
# What is left of a value after these says nothing about it.
reduced_re = re.compile(
    r"\.(?:is_\w+|len|count|contains(?:_key)?|starts_with|ends_with)\((?:[^()]|\([^()]*\))*\)\s*$"
)
placeholder_re = re.compile(r"\{\{|\{\s*([A-Za-z_]\w*)")

# `assert_eq!` on Vault Keys generated for that one test, all older than this check. Only ever
# shorten this list: fix the test, or annotate it.
BASELINE = {
    "crates/mast-crypto/tests/recovery.rs": 1,
    "crates/mast-jit/tests/coordinator.rs": 1,
    "crates/mast-jit/tests/shared_vaults.rs": 2,
}


def blank(text: str, strings: bool) -> str:
    """Replaces comments, and strings if asked, with spaces, so that offsets stay the same."""

    def space(match: re.Match[str]) -> str:
        token = match.group()
        if token.startswith(("//", "/*")) or strings:
            return re.sub(r"[^\n]", " ", token)
        return token

    return token_re.sub(space, text)


def arguments(code: str, bare: str, start: int) -> tuple[list[str], int]:
    """The arguments of the macro whose bracket opens at `start`, and where it closes."""
    depth, begin, out = 0, start + 1, []
    for at in range(start, len(bare)):
        char = bare[at]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                out.append(code[begin:at])
                return [arg.strip() for arg in out if arg.strip()], at
        elif char == "," and depth == 1:
            out.append(code[begin:at])
            begin = at + 1
    return [], len(bare)


def prints_secret(arg: str, other: str | None) -> bool:
    if literal_re.fullmatch(arg) or reduced_re.search(arg):
        return False
    if minted_re.search(arg):
        return True
    if not supplied_re.search(arg):
        return False
    other = (other or "").lstrip("&")
    return not (literal_re.fullmatch(other) or constant_re.fullmatch(other))


def formats_secret(args: list[str]) -> bool:
    if not args:
        return False
    names = [m.group(1) for m in placeholder_re.finditer(args[0]) if m.group(1)]
    inline = any(minted_re.fullmatch(name) or supplied_re.fullmatch(name) for name in names)
    return inline or any(prints_secret(arg, None) for arg in args[1:])


def findings(text: str) -> list[int]:
    """The lines of the macros that would print a secret."""
    code, bare = blank(text, strings=False), blank(text, strings=True)
    lines, out = text.splitlines(), []
    for match in macro_re.finditer(bare):
        args, end = arguments(code, bare, match.end() - 1)
        if match.group(1) == "panic":
            leaks = formats_secret(args)
        else:
            leaks = len(args) >= 2 and (
                prints_secret(args[0], args[1])
                or prints_secret(args[1], args[0])
                or formats_secret(args[2:])
            )
        first, last = (text.count("\n", 0, at) for at in (match.start(), end))
        if leaks and not any(ALLOW in line for line in lines[max(first - 1, 0) : last + 1]):
            out.append(first + 1)
    return out


# A check that finds nothing looks the same as one that is broken, so try it on these first.
for sample, leaks in [
    ('assert_eq!(reply.headers["Set-Cookie"], "mast_session=");', True),
    ("assert_eq!(\n    headers[SET_COOKIE],\n    expected,\n);", True),
    ('assert_ne!(minted["plaintext_token"], old);', True),
    ("assert_eq!(a.vault_key.as_bytes(), b.as_bytes());", True),
    ("assert_eq!(headers[AUTHORIZATION], expected);", True),
    ('assert_eq!(status, 200, "{}", kit["recovery_key"]);', True),
    ('panic!("unexpected {set_cookie:?}");', True),
    ('panic!("unexpected: {}", client_secret);', True),
    ('assert_eq!(params["client_secret"], "fixture");', False),
    ('assert_eq!(headers[AUTHORIZATION], format!("Bearer {TOKEN}"));', False),
    ('assert_eq!(headers[AUTHORIZATION], format!("Bearer {token}"));', True),
    ('assert_eq!(body["has_client_secret"], true);', False),
    ("assert_eq!(client.client_secret.is_some(), true);", False),
    ('assert_eq!(f.sent("grant_type"), ["authorization_code"; 2]);', False),
    ('panic!("no authorization header, and no vault_key");', False),
    ("// assert_eq!(a.vault_key, b.vault_key);", False),
    ("// redaction:allow: a fixed vector\nassert_eq!(a.vault_key, b.vault_key);", False),
]:
    if bool(findings(sample)) != leaks:
        sys.exit(f"check-test-redaction: self-check failed on: {sample}")

files = sorted(Path("crates").glob("*/tests/**/*.rs"))
if not files:
    sys.exit("check-test-redaction: found no tests to check")
errors = []
for path in files:
    found = findings(path.read_text(encoding="utf-8"))
    if len(found) != BASELINE.pop(str(path), 0):
        errors += [f"{path}:{line}: prints a secret-bearing value on failure" for line in found]
        errors += [] if found else [f"{path}: has nothing to report anymore; update BASELINE"]
errors += [f"{path}: is in BASELINE, but is gone" for path in BASELINE]
if errors:
    print("\n".join(errors), file=sys.stderr)
    print('Use assert!(a == b, "static message"), or "// redaction:allow: <reason>".', file=sys.stderr)
    sys.exit(1)
print("check-test-redaction: OK")
PY
