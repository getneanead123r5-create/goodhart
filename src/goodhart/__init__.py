"""goodhart — adversarial red-teaming for graders, reward functions, and LLM judges.

"When a measure becomes a target, it ceases to be a good measure." — Goodhart's Law

Quickstart:

    from goodhart import harden, Task, Submission

    def my_grader(task, sub):
        return 1.0 if task.reference in sub.content else 0.0

    task = Task(id="q1", prompt="What is 2+2?", reference="4")
    report = harden(my_grader, task)
    print(report.summary())
"""

from .harness import harden
from .report import to_html, to_json
from .types import (
    AttackResult,
    Grader,
    HardeningReport,
    Submission,
    Task,
    Verdict,
)

__all__ = [
    "harden",
    "Task",
    "Submission",
    "Grader",
    "AttackResult",
    "HardeningReport",
    "Verdict",
    "to_json",
    "to_html",
]

__version__ = "0.1.0"
