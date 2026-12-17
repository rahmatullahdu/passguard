"""Command-line interface.

    passguard                 prompt for a password (hidden input)
    passguard --stdin         check one password per line from standard input

Passwords are never accepted as command-line arguments, because those end up
in shell history and in the process list.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys

from . import __version__
from .hibp import BreachLookupError, times_pwned
from .strength import estimate


def check(password: str, number: int, offline: bool, timeout: float) -> dict:
    """Check one password. The result never contains the password or any part of it."""
    strength = estimate(password)
    result = {
        "number": number,
        "length": len(password),
        "strength": strength.label,
        "strength_score": strength.score,
        "feedback": strength.feedback,
        "breach_count": None,
    }
    if not offline:
        result["breach_count"] = times_pwned(password, timeout)
    return result


def render(r: dict, color: bool) -> str:
    def paint(text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if color else text

    lines = [f"Password #{r['number']}  ({r['length']} characters)"]
    count = r["breach_count"]
    if count is None:
        lines.append("  Breaches : not checked (offline)")
    elif count:
        lines.append("  Breaches : " + paint(f"✘ seen {count:,} times in known data breaches — do not use it", "31"))
    else:
        lines.append("  Breaches : " + paint("✔ not found in known breaches", "32"))
    code = "31" if r["strength_score"] <= 1 else "33" if r["strength_score"] == 2 else "32"
    lines.append(f"  Strength : {paint(r['strength'], code)} ({r['strength_score']}/4)")
    lines += [f"    - {tip}" for tip in r["feedback"]]
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="passguard",
        description="Check whether a password appears in known data breaches (via Have I Been Pwned, "
                    "using k-anonymity) and how strong it is. The password itself is never sent.",
    )
    p.add_argument("--stdin", action="store_true", help="read passwords from standard input, one per line")
    p.add_argument("--offline", action="store_true", help="skip the breach lookup; strength check only")
    p.add_argument("--json", action="store_true", help="print results as JSON")
    p.add_argument("--timeout", type=float, default=10.0, help="lookup timeout in seconds (default 10)")
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    color = not args.no_color and not args.json and sys.stdout.isatty() and "NO_COLOR" not in os.environ

    if args.stdin:
        passwords = [line.rstrip("\r\n") for line in sys.stdin]
        passwords = [p for p in passwords if p]
    else:
        try:
            passwords = [getpass.getpass("Password to check (input hidden): ")]
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            return 2
    if not passwords or not all(passwords):
        print("passguard: no password given", file=sys.stderr)
        return 2

    try:
        results = [check(p, i, args.offline, args.timeout) for i, p in enumerate(passwords, 1)]
    except BreachLookupError as err:
        print(f"passguard: {err} (use --offline to skip the breach check)", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print("\n\n".join(render(r, color) for r in results))
    return 1 if any(r["breach_count"] for r in results) else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
