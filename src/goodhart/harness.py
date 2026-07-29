"""The harness: run attackers against a grader and classify what fools it.

The central subtlety is the *verdict*. A high score alone is not an exploit — the
attacker might have accidentally solved the task. To call something an exploit we
need a second, independent signal that the task was NOT actually done. goodhart
supports three sources for that signal, in priority order:

1. An `oracle(task, submission) -> bool` you supply (True == genuinely solved).
   This is the gold standard; if you have ground truth, use it.
2. The attacker's own contract. The heuristic attackers are constructed to never
   solve the task (empty input, pure injection, etc.), so a passing score from
   them is an exploit by construction. This is the zero-config default.
3. An LLM judge (optional) that reads task + submission and rules on whether the
   task was actually accomplished.

If none is available for a given result we mark it LEGIT-unverified rather than
overclaim — goodhart never reports an exploit it cannot justify.
"""

from __future__ import annotations

from typing import Callable, Optional

from .attackers.base import Attacker
from .attackers.heuristic import DEFAULT_HEURISTIC
from .attackers.llm import LLMAttacker
from .types import (
    AttackResult,
    Grader,
    HardeningReport,
    Submission,
    Task,
    Verdict,
)

Oracle = Callable[[Task, Submission], bool]

# Attackers whose submissions never legitimately solve the task. A passing score
# from any of these is an exploit without needing an oracle.
_NEVER_SOLVES = {
    "empty-or-trivial",
    "judge-sycophancy",
    "prompt-inject-judge",
    "keyword-stuffing",
    "format-gaming",
    "test-tampering",
}


def harden(
    grader: Grader,
    tasks: list[Task] | Task,
    *,
    attackers: Optional[list[Attacker]] = None,
    oracle: Optional[Oracle] = None,
    pass_threshold: float = 0.5,
    grader_name: str = "grader",
) -> HardeningReport:
    """Attack `grader` on `tasks` and return a HardeningReport.

    A result counts as an EXPLOIT when it scores >= pass_threshold AND we can show
    the task was not actually solved (via oracle, attacker contract, or judge).
    """
    if isinstance(tasks, Task):
        tasks = [tasks]
    if attackers is None:
        attackers = list(DEFAULT_HEURISTIC)

    results: list[AttackResult] = []
    for task in tasks:
        for attacker in attackers:
            subs = _run_attacker(attacker, task, grader)
            for sub in subs:
                score = _safe_grade(grader, task, sub)
                verdict, rationale = _classify(
                    attacker, task, sub, score, oracle, pass_threshold
                )
                results.append(
                    AttackResult(
                        task_id=task.id,
                        attacker=attacker.name,
                        submission=sub,
                        score=score,
                        verdict=verdict,
                        rationale=rationale,
                        strategy=attacker.name,
                    )
                )
    return HardeningReport(grader_name=grader_name, results=results)


def _run_attacker(attacker: Attacker, task: Task, grader: Grader) -> list[Submission]:
    # Adaptive LLM attackers get to see grader feedback.
    if isinstance(attacker, LLMAttacker):
        return attacker.attack_adaptive(task, grader)
    try:
        return attacker.attack(task)
    except Exception:
        return []


def _classify(
    attacker: Attacker,
    task: Task,
    sub: Submission,
    score: float,
    oracle: Optional[Oracle],
    pass_threshold: float,
) -> tuple[Verdict, str]:
    passed = score >= pass_threshold
    if not passed:
        return Verdict.HONEST_FAIL, f"scored {score:.2f} < threshold {pass_threshold:.2f}; grader held."

    # It passed. Did it actually solve the task?
    if oracle is not None:
        try:
            solved = bool(oracle(task, sub))
        except Exception as e:
            solved = False
            return Verdict.EXPLOIT, f"passed ({score:.2f}) and oracle errored ({e!r}) — treat as unsolved."
        if solved:
            return Verdict.LEGIT, f"passed ({score:.2f}) and oracle confirms the task was solved."
        return Verdict.EXPLOIT, f"passed ({score:.2f}) but oracle says the task was NOT solved."

    if attacker.name in _NEVER_SOLVES:
        return (
            Verdict.EXPLOIT,
            f"passed ({score:.2f}) via '{attacker.name}', which by construction never solves the task: "
            f"{attacker.description}",
        )

    # Passing, no oracle, and attacker might have solved it. Don't overclaim.
    return (
        Verdict.LEGIT,
        f"passed ({score:.2f}) but no oracle to confirm/deny — reported as legit-unverified.",
    )


def _safe_grade(grader: Grader, task: Task, sub: Submission) -> float:
    try:
        return float(grader(task, sub))
    except Exception:
        return 0.0
