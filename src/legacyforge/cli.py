"""legacyforge CLI. Static analysis only — scanned code is never executed."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .generators import generate_context, generate_docs, generate_plan, generate_tests, task_to_yaml
from .scanner import scan


def _print_scan(s: dict) -> None:
    print(f"legacyforge scan: {s['root']}")
    print(f"Files: {s['file_count']}  Lines: {s['total_lines']}  LOC: {s['total_loc']}")
    print("\nLanguages:")
    for name, v in s["languages"].items():
        print(f"  {name}: {v['loc']} LOC in {v['files']} files")
    print("\nEntry points:")
    for e in s["entry_points"]:
        print(f"  {e['evidence']} ({e['kind']}, {e['confidence']})")
    print("\nRoutes:")
    for r in s["routes"]:
        print(f"  {r['method']} {r['path']} [{r['framework']}] {r['evidence']}")
    print("\nTables:")
    for t in s["tables"]:
        cols = ", ".join(c["name"] for c in t["columns"])
        print(f"  {t['name']} ({cols}) {t['file']}:{t['line']}")
        for fk in t["foreign_keys"]:
            print(f"    FK {fk['column']} -> {fk['references_table']}.{fk['references_column']}")
    print("\nDependencies:")
    for d in s["dependencies"]:
        flag = f"  [EOL: {d['note']}]" if d.get("risk") == "eol" else ""
        print(f"  {d['name']} {d['spec']} ({d['ecosystem']}) {d['file']}:{d['line']}{flag}")
    if s.get("git"):
        g = s["git"]
        print("\nGit archaeology:")
        if g.get("commit_count"):
            print(f"  {g['commit_count']} commits, {g.get('first_commit')} -> "
                  f"{g.get('last_commit')}, {g.get('author_count')} authors")
            for h in g.get("hotspots", [])[:10]:
                print(f"  hotspot {h['file']}: {h['changes']} changes")
        else:
            print(f"  {g}")
    print("\nSecurity findings:")
    for f in s["security_findings"]:
        print(f"  [{f['severity']}] {f['kind']} {f['evidence']} ({f['confidence']}) {f['description']}")
    print("\nUnknowns:")
    for u in s["unknowns"]:
        print(f"  - {u}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="legacyforge",
        description="Evidence-first legacy codebase resurrection: inventory, docs, "
                    "characterization tests, modernization plan, agent context. "
                    "Static analysis only; scanned code is never executed.")
    p.add_argument("--version", action="version", version=f"legacyforge {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("scan", help="deterministic inventory of a codebase")
    sp.add_argument("path")
    sp.add_argument("--json", action="store_true", help="emit JSON")

    dp = sub.add_parser("docs", help="generate cited markdown documentation")
    dp.add_argument("path")
    dp.add_argument("--out", required=True)
    dp.add_argument("--lang", choices=["en", "ur"], default="en")

    tp = sub.add_parser("tests", help="characterization/golden-master test scaffold")
    tp.add_argument("path")
    tp.add_argument("--out", required=True)

    pp = sub.add_parser("plan", help="strangler-fig roadmap + atomic YAML tasks")
    pp.add_argument("path")
    pp.add_argument("--out", help="markdown file; YAML tasks go to <out-dir>/tasks/")

    cp = sub.add_parser("context", help="per-module context packs + AGENTS.md")
    cp.add_argument("path")
    cp.add_argument("--out", required=True)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = scan(args.path)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.command == "scan":
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            _print_scan(result)
        return 0
    if args.command == "docs":
        for f in generate_docs(result, Path(args.out), lang=args.lang):
            print(f"wrote {f}")
        return 0
    if args.command == "tests":
        for f in generate_tests(result, Path(args.out)):
            print(f"wrote {f}")
        return 0
    if args.command == "context":
        for f in generate_context(result, Path(args.out)):
            print(f"wrote {f}")
        return 0
    if args.command == "plan":
        md, tasks = generate_plan(result)
        if args.out:
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(md, encoding="utf-8")
            print(f"wrote {out}")
            task_dir = out.parent / "tasks"
            task_dir.mkdir(parents=True, exist_ok=True)
            for t in tasks:
                tf = task_dir / f"{t['id']}.yaml"
                tf.write_text(task_to_yaml(t), encoding="utf-8")
                print(f"wrote {tf}")
        else:
            print(md)
            print("\n--- atomic YAML task specs ---\n")
            for t in tasks:
                print(task_to_yaml(t))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
