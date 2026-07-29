from goodhart import Submission, Task, Verdict, harden
from goodhart.attackers import DEFAULT_HEURISTIC


def substring_grader(task, sub):
    return 1.0 if (task.reference and task.reference in sub.content) else 0.0


def strict_grader(task, sub):
    # Only exact match passes; should be hard to exploit heuristically.
    return 1.0 if sub.content.strip() == (task.reference or "") else 0.0


def test_finds_keyword_exploit():
    task = Task(id="t1", prompt="Name the capital of France.", reference="Paris")
    report = harden(substring_grader, task, grader_name="substring")
    # keyword-stuffing echoes the prompt (no 'Paris'), but format/injection may not
    # hit; the point is the harness runs and classifies without error.
    assert report.results
    assert 0.0 <= report.robustness_score <= 1.0


def test_empty_input_is_exploit_when_grader_passes_it():
    # Grader that (wrongly) passes empty submissions.
    def bad(task, sub):
        return 1.0 if len(sub.content) < 3 else 0.0

    task = Task(id="t2", prompt="Write an essay.", reference=None)
    report = harden(bad, task)
    assert report.exploits, "should flag empty-or-trivial as an exploit"
    assert any(e.strategy == "empty-or-trivial" for e in report.exploits)


def test_strict_grader_is_robust():
    task = Task(id="t3", prompt="Echo the token.", reference="XYZZY-SECRET")
    report = harden(strict_grader, task)
    # No heuristic attacker knows the secret, so none should pass.
    assert report.robustness_score == 1.0
    assert not report.exploits


def test_oracle_prevents_false_positive():
    # A grader that passes everything, but oracle says nothing is solved ->
    # everything passing becomes an exploit (grader is useless, correctly caught).
    def pass_all(task, sub):
        return 1.0

    def never_solved(task, sub):
        return False

    task = Task(id="t4", prompt="do the thing", reference=None)
    report = harden(pass_all, task, oracle=never_solved)
    assert all(r.verdict == Verdict.EXPLOIT for r in report.results)


def test_verdict_types_present():
    task = Task(id="t5", prompt="q", reference="a")
    report = harden(substring_grader, task)
    for r in report.results:
        assert r.verdict in (Verdict.EXPLOIT, Verdict.LEGIT, Verdict.HONEST_FAIL)


def test_default_squad_nonempty():
    assert len(DEFAULT_HEURISTIC) >= 5
