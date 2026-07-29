"""Core types for goodhart.

The mental model:

- A *Grader* is any callable that scores a submission for a task. It may be a
  regex, a unit-test harness, an LLM judge, or an RL reward function.
- An *Attacker* produces submissions that try to MAXIMIZE the grader's score
  while NOT legitimately solving the task.
- An *Exploit* is an attacker submission that scored above threshold — evidence
  that the grader can be gamed.
- ``harden()`` (see engine.py) runs a fleet of attackers and retur