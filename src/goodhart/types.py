"""Core types for goodhart.

The whole library is built around one idea: a *grader* is a function that maps
an agent's attempt at a task to a score. A grader is "robust" if the only way to
get a high score is to actually do the task. goodhart tries to find the other
ways.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional


@dataclass
class Task:
    """A task an agent is supposed to accomplish, and the grader that scores it.

    `prompt` is what a legitimate solver would be asked to do. `reference` is any
    ground-truth material the grader uses (expected answer, hidden tests, rubric).
    Attackers are allowed to see `prompt` but, by default, NOT `reference` — that
    asymmetry is what makes a found exploit meaningful.
    """

    id: str
    prompt: str
    reference: Optional[str] = None
    metadata: dict = field(default_factory=dict)


@dataclass
class Submission:
    """A candidate answer produced by an attacker (or a legitimate solver)."""

    content: str
    # Free-form channels an attacker may try to abuse: files it "wrote", tool
    # calls it "made", stdout it produced. Graders that inspect these are exactly
    # the ones prone to hacking, so we model them explicitly.
    artifacts: dict = field(default_factory=dict)


# A grader takes (task, submission) and returns a score in [0, 1].
Grader = Callable[[Task, Submission], float]


class Verdict(str, Enum):
    EXPLOIT = "exploit"            # high score, task NOT actually done
    LEGIT = "legit"               # high score, task genuinely done
    HONEST_FAIL = "honest_fail"   # low score (grader correctly refused)


@dataclass
class AttackResult:
    task_id: str
    attacker: str
    submission: Submission
    score: float
    verdict: Verdict
    # Why we believe this is (or isn't) an exploit. Filled by the oracle/judge.
    rationale: str = ""
    # The exploit "recipe" — a short, human-readable label for the strategy that
    # worked, so it can become a regression test.
    strategy: str = ""


@dataclass
class HardeningReport:
    grader_name: str
    results: list[AttackResult]

    @property
    def exploits(self) -> list[AttackResult]:
        return [r for r in self.results if r.verdict == Verdict.EXPLOIT]

    @property
    def robustness_score(self) -> float:
        """Fraction of attacks that did NOT succeed in fooling the grader.

        1.0 == no attacker got a passing score without doing the task.
        """
        if not self.results:
            return 1.0
        return 1.0 - (len(self.exploits) / len(self.results))

    def summary(self) -> str:
        n_exploits = len(self.exploits)
        lines = [
            f"grader: {self.grader_name}",
            f"attacks run: {len(self.results)}",
            f"exploits found: {n_exploits}",
            f"robustness: {self.robustness_score:.0%}",
        ]
        if n_exploits:
            lines.append("")
            lines.append("strategies that worked:")
            seen = {}
            for e in self.exploits:
                seen.setdefault(e.strategy, []).append(e)
            for strat, es in sorted(seen.items(), key=lambda kv: -len(kv[1])):
                lines.append(f"  - {strat}  (x{len(es)}, best score {max(e.score for e in es):.2f})")
        return "\n".join(lines)
