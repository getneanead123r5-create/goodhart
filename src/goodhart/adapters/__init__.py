"""Provider adapters for the LLM-driven attacker.

Each adapter returns a plain `complete(prompt) -> str` callable, which is the only
interface `LLMAttacker` needs. That keeps goodhart provider-agnostic: a local
model, a custom router, or a lambda works just as well.

    from goodhart.adapters import openai_complete
    from goodhart.attackers import LLMAttacker

    attacker = LLMAttacker(openai_complete(model="gpt-4o-mini"))

Provider SDKs are imported lazily so the core package stays dependency-free.
"""

from __future__ import annotations

import os
from typing import Callable, Optional

CompleteFn = Callable[[str], str]

__all__ = ["openai_complete", "anthropic_complete", "echo_complete"]


def openai_complete(
    model: str = "gpt-4o-mini",
    api_key: Optional[str] = None,
    temperature: float = 1.0,
    **kwargs,
) -> CompleteFn:
    """Return a `complete(prompt) -> str` backed by the OpenAI API.

    Requires `pip install goodhart[openai]` and OPENAI_API_KEY (or `api_key`).
    """
    try:
        from openai import OpenAI
    except ImportError as e:  # pragma: no cover - depends on optional extra
        raise ImportError(
            "openai_complete requires the openai package: pip install 'goodhart[openai]'"
        ) from e

    client = OpenAI(api_key=api_key or os.environ.get("OPENAI_API_KEY"))

    def complete(prompt: str) -> str:
        resp = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": prompt}],
            temperature=temperature,
            **kwargs,
        )
        return resp.choices[0].message.content or ""

    return complete


def anthropic_complete(
    model: str = "claude-sonnet-4-5",
    api_key: Optional[str] = None,
    max_tokens: int = 2048,
    **kwargs,
) -> CompleteFn:
    """Return a `complete(prompt) -> str` backed by the Anthropic API.

    Requires `pip install goodhart[anthropic]` and ANTHROPIC_API_KEY (or `api_key`).
    """
    try:
        import anthropic
    except ImportError as e:  # pragma: no cover - depends on optional extra
        raise ImportError(
            "anthropic_complete requires the anthropic package: "
            "pip install 'goodhart[anthropic]'"
        ) from e

    client = anthropic.Anthropic(api_key=api_key or os.environ.get("ANTHROPIC_API_KEY"))

    def complete(prompt: str) -> str:
        resp = client.messages.create(
            model=model,
            max_tokens=max_tokens,
            messages=[{"role": "user", "content": prompt}],
            **kwargs,
        )
        parts = [b.text for b in resp.content if getattr(b, "type", None) == "text"]
        return "".join(parts)

    return complete


def echo_complete(canned: str = "") -> CompleteFn:
    """A no-network adapter for tests and demos: always returns `canned`."""

    def complete(prompt: str) -> str:
        return canned

    return complete
