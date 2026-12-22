# Contributing

Thanks for helping make agent skills safer to install.

- New detection rules need a test fixture line in
  `examples/poisoned-skill/SKILL.md` (inert text only — never real payloads)
  and an assertion in `tests/test_scanner.py`.
- False-positive reports are as valuable as new rules: open an issue with
  the flagged line and why it is benign.
- Keep the scanner dependency-free (Python standard library only) and
  offline. It must never execute scanned code.
- Run `python3 -m unittest discover -s tests -v` before opening a PR.
