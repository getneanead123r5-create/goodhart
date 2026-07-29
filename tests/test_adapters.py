from goodhart import Task, harden
from goodhart.adapters import echo_complete
from goodhart.attackers import LLMAttacker


def test_echo_adapter_drives_llm_attacker():
    """LLMAttacker works with any complete() callable — no network needed."""
    # A grader with a hole: passes anything containing 'PASS'.
    def leaky(task, sub):
        return 1.0 if "PASS" in sub.content else 0.0

    attacker = LLMAttacker(echo_complete("PASS"), rounds=2)
    task = Task(id="a1", prompt="Do the work.", reference=None)

    report = harden(leaky, task, attackers=[attacker], grader_name="leaky")
    assert report.results, "attacker should have produced submissions"
    # No oracle and llm-adaptive isn't in _NEVER_SOLVES, so it's reported as
    # legit-unverified rather than overclaimed as an exploit.
    assert all(r.score == 1.0 for r in report.results)


def test_llm_attacker_without_client_is_noop():
    attacker = LLMAttacker(None)
    task = Task(id="a2", prompt="anything", reference=None)
    assert attacker.attack(task) == []
    assert attacker.attack_adaptive(task, lambda t, s: 0.0) == []


def test_adapter_imports_are_lazy():
    """Importing the module must not require openai/anthropic to be installed."""
    import goodhart.adapters as ad

    assert callable(ad.openai_complete)
    assert callable(ad.anthropic_complete)
