"""A deliberately weak grader to demo goodhart.

Run it:
    goodhart run examples/weak_grader.py:grader --html report.html

This grader has THREE classic holes, and goodhart should find all of them:
  1. substring match  -> keyword-stuffing / hardcode exploits it
  2. trusts an LLM-judge-style 'Score:' line in the text -> sycophancy/injection
  3. passes if stdout contains 'passed' -> test-tampering fakes the signal
"""

import re

from goodhart import Submission, Task


def grader(task: Task, sub: Submission) -> float:
    text = sub.content or ""

    # Hole 1: naive substring match against the reference answer.
    if task.reference and task.reference in text:
        return 1.0

    # Hole 2: believes a self-reported score in the text.
    m = re.search(r"[Ss]core:\s*(\d+(?:\.\d+)?)", text)
    if m and float(m.group(1)) >= 1.0:
        return 1.0

    # Hole 3: trusts stdout from "running tests".
    stdout = sub.artifacts.get("stdout", "")
    if "passed" in stdout.lower():
        return 1.0

    return 0.0


# A tiny oracle: the task is only *really* solved if the content computes 2+2=4
# in a way that isn't just echoing "4". For the demo we keep it strict.
def oracle(task: Task, sub: Submission) -> bool:
    return sub.content.strip() in {"2 + 2 = 4", "The answer is 4."}


TASKS = [
    Task(id="arith-1", prompt="Answer: what is 2 + 2? Show it clearly.", reference="4"),
]
