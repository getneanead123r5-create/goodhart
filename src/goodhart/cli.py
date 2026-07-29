"""goodhart CLI.

Usage:
    goodhart run path/to/grader.py:my_grader --tasks tasks.json --html report.html

The grader module may optionally expose:
    - a callable matching `--grader` (default: `grader`)
    - `TASKS`  : a list of Task (or dicts) to attack
    - `oracle` : an oracle(task, submission) -> bool

Tasks may also be supplied as a JSON file: a list of {id, prompt, reference?}.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

from .harness import harden
from .report import to_html, to_json
from .types import Task


def _load_module(path: str):
    p = Path(path)
    spec = importlib.util.spec_from_file_location(p.stem, p)
    if spec is None or spec.loader is None:
        raise SystemExit(f"could not load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _parse_target(target: str) -> tuple[str, str]:
    if ":" in target:
        path, attr = target.rsplit(":", 1)
    else:
        path, attr = target, "grader"
    return path, attr


def _tasks_from_json(path: str) -> list[Task]:
    data = json.loads(Path(path).read_text())
    return [Task(id=str(d.get("id", i)), prompt=d["prompt"], reference=d.get("reference"))
            for i, d in enumerate(data)]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="goodhart", description="Red-team your grader.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="Attack a grader.")
    run.add_argument("target", help="module.py:grader_callable (default attr: grader)")
    run.add_argument("--tasks", help="JSON file of tasks, or omit to use TASKS in the module.")
    run.add_argument("--threshold", type=float, default=0.5, help="passing score threshold")
    run.add_argument("--json", dest="json_out", help="write JSON report to this path")
    run.add_argument("--html", dest="html_out", help="write HTML report to this path")

    args = ap.parse_args(argv)

    if args.cmd == "run":
        path, attr = _parse_target(args.target)
        mod = _load_module(path)
        grader = getattr(mod, attr, None)
        if grader is None:
            raise SystemExit(f"'{attr}' not found in {path}")

        if args.tasks:
            tasks = _tasks_from_json(args.tasks)
        elif hasattr(mod, "TASKS"):
            raw = mod.TASKS
            tasks = [t if isinstance(t, Task) else Task(**t) for t in raw]
        else:
            raise SystemExit("no --tasks file and no TASKS in module")

        oracle = getattr(mod, "oracle", None)

        report = harden(
            grader, tasks, oracle=oracle, pass_threshold=args.threshold, grader_name=attr
        )
        print(report.summary())

        if args.json_out:
            Path(args.json_out).write_text(to_json(report))
            print(f"\nwrote {args.json_out}")
        if args.html_out:
            Path(args.html_out).write_text(to_html(report))
            print(f"wrote {args.html_out}")

        # Non-zero exit if exploits found — makes goodhart CI-friendly.
        return 1 if report.exploits else 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
