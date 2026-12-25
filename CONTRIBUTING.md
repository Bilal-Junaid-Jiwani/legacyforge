# Contributing

Thanks for helping forge old code into something maintainable.

1. Fork, branch, and keep changes focused.
2. Stdlib only, Python >= 3.10. No new runtime dependencies without discussion.
3. Static analysis only — never execute scanned/untrusted code, in code or tests.
   Test fixtures must be inert text.
4. Every finding/claim needs `file:line` evidence and a confidence level.
5. Run the suite: `PYTHONPATH=src python3 -m unittest discover -s tests`
6. Update `CHANGELOG.md` for user-visible changes.

Bug reports: include the command, a minimal inert fixture, and expected vs actual output.
