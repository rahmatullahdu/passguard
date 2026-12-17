"""Have I Been Pwned "Pwned Passwords" lookups using k-anonymity.

Only the first five characters of the password's SHA-1 hash leave the machine.
The service answers with every hash suffix that shares that prefix, and the
match is done locally, so neither the password nor its full hash is ever sent.
"""

from __future__ import annotations

import hashlib
import os
import urllib.error
import urllib.request

from . import __version__

API = "https://api.pwnedpasswords.com/range/"
USER_AGENT = f"passguard/{__version__} (+https://github.com/rahmatullahdu/passguard)"


class BreachLookupError(Exception):
    """The breach database could not be reached or gave a bad answer."""


def split_hash(password: str) -> tuple[str, str]:
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def fetch_range(prefix: str, timeout: float = 10.0) -> dict[str, int]:
    """Return {hash_suffix: times_seen} for one 5-character prefix."""
    request = urllib.request.Request(
        os.environ.get("PASSGUARD_API", API) + prefix,
        # Padding makes every response a similar size, so the prefix cannot be
        # guessed from traffic size alone. Padded entries have a count of 0.
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError) as err:
        reason = getattr(err, "reason", err)
        raise BreachLookupError(f"could not reach the breach database: {reason}") from err

    result: dict[str, int] = {}
    for line in body.splitlines():
        suffix, sep, count = line.strip().partition(":")
        if not sep:
            continue
        try:
            result[suffix.upper()] = int(count)
        except ValueError:
            raise BreachLookupError(f"unexpected response line: {line[:60]!r}") from None
    return result


def times_pwned(password: str, timeout: float = 10.0) -> int:
    """How many times this password appears in known breaches (0 if never)."""
    prefix, suffix = split_hash(password)
    return fetch_range(prefix, timeout).get(suffix, 0)
