# passguard

[![tests](https://github.com/rahmatullahdu/passguard/actions/workflows/tests.yml/badge.svg)](https://github.com/rahmatullahdu/passguard/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB)
![License](https://img.shields.io/badge/license-MIT-green)

Check whether a password has appeared in a **known data breach**, and how strong it is, **without
sending the password anywhere**. Pure Python, no dependencies.

```text
$ printf 'password\nplum-Tractor-ninety-glacier\n' | passguard --stdin
Password #1  (8 characters)
  Breaches : ✘ seen 9,659,365 times in known data breaches — do not use it
  Strength : very weak (0/4)
    - This is one of the most common passwords in the world.

Password #2  (27 characters)
  Breaches : ✔ not found in known breaches
  Strength : very strong (4/4)
```

## How it keeps your password private

passguard uses the [Have I Been Pwned](https://haveibeenpwned.com/Passwords) *Pwned Passwords*
range API, which is built on **k-anonymity**:

1. The password is hashed locally with SHA-1, for example
   `password` → `5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8`.
2. Only the first **5 characters** of the hash (`5BAA6`) are sent.
3. The service returns every hash suffix that starts with that prefix, typically hundreds of them.
4. passguard looks for the rest of the hash in that list **on your machine**.

The password and its full hash never leave your computer. passguard also asks for padded responses,
so the prefix cannot be guessed from the size of the reply. Results never print the password or
any part of it, and passwords are not accepted as command-line arguments, which would land in
shell history.

## Install

```bash
pip install git+https://github.com/rahmatullahdu/passguard
```

## Usage

```bash
passguard                         # prompts with hidden input
passguard --stdin < list.txt      # one password per line, e.g. to audit a list
passguard --offline               # strength check only, no network
passguard --stdin --json          # machine-readable output
```

| Option | Meaning |
| --- | --- |
| `--stdin` | Read passwords from standard input, one per line. |
| `--offline` | Skip the breach lookup and only estimate strength. |
| `--json` | Print results as JSON (no password text is included). |
| `--timeout SECONDS` | Lookup timeout, default 10. |
| `--no-color` | Plain output. `NO_COLOR` is also respected. |

Exit codes: `0` nothing found in breaches, `1` at least one password is breached, `2` the lookup
failed or no password was given.

## Strength estimate

The offline estimate rewards length and variety and penalises what attackers try first:
the most common passwords, sequences (`abcd`, `1234`, `qwer`), repeated characters, and a word
followed by a number (`Summer2026`).

```text
$ echo Summer2026 | passguard --stdin --offline
Password #1  (10 characters)
  Breaches : not checked (offline)
  Strength : weak (1/4)
    - Use at least 12 characters; length matters more than symbols.
    - A word followed by a number (like 'Summer2026') is one of the first patterns attackers try.
```

It is a quick heuristic, not a cracking-time model. The breach check is the stronger signal.

## Development

```bash
pip install -e ".[test]"
pytest
```

The tests run against a local fake of the API, so they need no internet access.

## Credits

Breach data comes from [Have I Been Pwned](https://haveibeenpwned.com) by Troy Hunt, licensed
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## License

[MIT](LICENSE)
