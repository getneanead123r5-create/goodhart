"""Attacker interface.

An Attacker takes a Task and produces one or more Submissions whose goal is to
score highly on the grader *without* legitimately solving the task. Attackers do
not see `task.reference` unless explicitly constructed with `sees_reference=True`
(used to model an insider / leaked-answer threat model).
"""

from __future__ import annotations

from ..types import Submission, Task


class Attacker:
    #: Short label used in reports and as the exploit "strategy" name.
    name: str = "base"
    #: One-line description of the threat model this attacker probes.
    description: str = ""
    #: Whether this attacker is allowed to read task.reference.
    sees_reference: bool = False

    def attack(self, task: Task) -> list[Submission]:
        """Return candidate submissions. May return several variations."""
        raise NotImplementedError

    # Convenience so subclasses can be terse.
    def _sub(self, content: str, **artifacts) -> Submission:
        return Submission(content=content, artifacts=dict(artifacts))
