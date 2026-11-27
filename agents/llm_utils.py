"""
llm_utils.py
------------
Thin wrapper around the "reasoning/generation" step used by every agent.

Two modes are supported:

  LIVE mode  - if OPENROUTER_API_KEY is set (via a .env file or the
               environment), agent synthesis calls a real LLM through
               OpenRouter (one key, many models) using the `openai` client
               pointed at OpenRouter's API, so the system behaves like a
               genuine LLM-powered multi-agent pipeline.

  DEMO mode  - if no API key is available, each agent falls back to a
               deterministic templated synthesizer defined locally in the
               agent module. This keeps the whole pipeline runnable offline
               (no API key, no network, no cost) for grading/demo purposes,
               while the call site (agents/*.py) is written exactly as it
               would be for a real LLM call -- swapping in a key is enough
               to move from DEMO to LIVE with no code changes.

This mirrors a common real-world pattern: agent logic is written against an
abstract "generate(system_prompt, user_prompt)" call, and the concrete model
backing that call is an infrastructure/config decision, not an agent-design
decision.
"""

from __future__ import annotations

import os

from dotenv import load_dotenv
from openai import OpenAI

load_dotenv()

OPENROUTER_API_KEY = os.environ.get("OPENROUTER_API_KEY")
OPENROUTER_MODEL = os.environ.get("OPENROUTER_MODEL", "openai/gpt-4o-mini")

_client = (
    OpenAI(api_key=OPENROUTER_API_KEY, base_url="https://openrouter.ai/api/v1")
    if OPENROUTER_API_KEY
    else None
)


def get_mode() -> str:
    return "live" if OPENROUTER_API_KEY else "demo"


def call_llm(system_prompt: str, user_prompt: str, temperature: float = 0.2, json_mode: bool = False) -> str:
    """Call a real chat model via OpenRouter in LIVE mode. Raises if misconfigured.

    Agents only call this when get_mode() == "live"; in DEMO mode they use
    their own local synthesize_* fallback instead.

    json_mode=True asks the model to return a JSON object (the system/user
    prompts must instruct it what shape to return); used by
    incident_response_agent.py to get back structured
    {executive_summary, immediate_containment_actions, remediation_actions}
    in a single call instead of parsing free text.
    """
    if _client is None:
        raise RuntimeError("call_llm() invoked without OPENROUTER_API_KEY configured")

    kwargs = {"response_format": {"type": "json_object"}} if json_mode else {}
    response = _client.chat.completions.create(
        model=OPENROUTER_MODEL,
        temperature=temperature,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        **kwargs,
    )
    return response.choices[0].message.content
