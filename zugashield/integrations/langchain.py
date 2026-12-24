"""
ZugaShield - LangChain Integration
=====================================

Callback handler that checks LLM prompts, tool calls, and LLM outputs
at the LangChain framework level.

Hooks:
    on_chat_model_start, on_llm_start  check prompts before the LLM (Layer 2)
    on_tool_start                      checks tool calls before they run (Layer 3)
    on_llm_end                         checks LLM output for data leaks (Layer 5)

Usage:
    from langchain_openai import ChatOpenAI
    from zugashield import ZugaShield
    from zugashield.integrations.langchain import ZugaShieldCallbackHandler

    shield = ZugaShield()
    handler = ZugaShieldCallbackHandler(shield=shield)
    llm = ChatOpenAI(callbacks=[handler])

For chains and agents, pass it at call time so the tools are covered too:
    agent.invoke(inputs, config={"callbacks": [handler]})
"""

from __future__ import annotations

import logging
import uuid
from typing import Any, Dict, List, Optional

from zugashield.integrations._chat import ChatFilter

logger = logging.getLogger(__name__)


class SecurityError(Exception):
    """Raised when ZugaShield blocks an LLM or tool operation."""


# If langchain_core is not installed the handler is still importable.
#
# This must be the plain (sync) handler. LangChain runs the async handlers of a
# sync call, such as llm.invoke(), in a helper that swallows every exception, so
# an async handler can never stop one. A sync handler works for both.
try:
    from langchain_core.callbacks import BaseCallbackHandler as _LCBase
except ImportError:

    class _LCBase:  # type: ignore[no-redef]
        """Minimal stub so ZugaShieldCallbackHandler is importable without LangChain."""


class ZugaShieldCallbackHandler(_LCBase):  # type: ignore[misc]
    """
    LangChain callback handler that runs ZugaShield checks at each
    stage of the LLM pipeline.

    Raises ``SecurityError`` to abort the LangChain invocation when a threat
    is detected. LangChain propagates this as a regular Python exception,
    which the caller can catch.

    A streamed answer is checked when it is complete, so its chunks have already
    reached the caller by then.

    Args:
        shield:   Optional ZugaShield instance. Defaults to the singleton.
        raise_on_block: If True (default), raise SecurityError on BLOCK/QUARANTINE.
                        If False, log and continue (soft mode, use with care).
        session_id: Session identifier forwarded to tool_guard and anomaly detector.
                    Use one handler per user session. Left out, each handler
                    gets a session of its own.
    """

    raise_error = True  # without this LangChain logs our SecurityError and goes on

    def __init__(
        self,
        shield: Any = None,
        raise_on_block: bool = True,
        session_id: Optional[str] = None,
    ) -> None:
        super().__init__()
        self._shield_instance = shield
        self._raise_on_block = raise_on_block
        # Its own session unless told otherwise: with a shared name, one user's
        # attack would get every other user blocked.
        self._session_id = session_id or f"handler-{uuid.uuid4().hex}"
        self._chat = ChatFilter()

    def _get_shield(self) -> Any:
        if self._shield_instance is None:
            from zugashield import get_zugashield

            self._shield_instance = get_zugashield()
        return self._shield_instance

    def _maybe_raise(self, decision: Any, context: str) -> None:
        """Raise SecurityError if the decision is blocked and raise_on_block is set."""
        threat = decision.threats_detected[0] if decision.threats_detected else None
        description = threat.description if threat else "Unknown threat"
        if decision.is_blocked:
            msg = f"ZugaShield [{decision.layer}] blocked {context}: {description}"
            logger.warning("[ZugaShield] %s", msg)
            if self._raise_on_block:
                raise SecurityError(msg)
        elif decision.requires_approval:
            logger.warning(
                "[ZugaShield] %s wants approval for %s, letting it pass: %s",
                decision.layer,
                context,
                description,
            )

    def _check_prompt(self, text: str, context: Dict[str, Any], label: str) -> bool:
        """True when the text was checked and is not blocked."""
        shield = self._get_shield()  # outside the try: a shield that cannot start must not mean "no checks"
        try:
            decision = shield.check_prompt_sync(
                text, context={**context, "session_id": self._session_id}
            )
            self._maybe_raise(decision, label)
            return not decision.is_blocked
        except SecurityError:
            raise
        except Exception:
            logger.exception("[ZugaShield] prompt check error for %s — fail-open", label)
            return False

    # ------------------------------------------------------------------
    # Layer 2: Prompt Armor, before the LLM sees the prompt
    # ------------------------------------------------------------------

    def on_chat_model_start(
        self, serialized: Optional[Dict[str, Any]], messages: List[List[Any]], **kwargs: Any
    ) -> None:
        """
        Check the messages of a chat, except system and model messages.

        Without this method LangChain glues the chat into one string with
        "Human:" and "AI:" labels, which the shield reads as a faked conversation.
        """
        model_name = _model_name(serialized)
        for i, chat in enumerate(messages):
            for text in self._chat.to_check(chat):
                if self._check_prompt(text, {"model": model_name, "prompt_index": i}, f"prompt[{i}]"):
                    self._chat.remember(text)

    def on_llm_start(
        self, serialized: Optional[Dict[str, Any]], prompts: List[str], **kwargs: Any
    ) -> None:
        """Check each prompt of a plain text (non-chat) model."""
        model_name = _model_name(serialized)
        for i, prompt in enumerate(prompts):
            self._check_prompt(prompt, {"model": model_name, "prompt_index": i}, f"prompt[{i}]")

    # ------------------------------------------------------------------
    # Layer 3: Tool Guard, before a tool runs
    # ------------------------------------------------------------------

    def on_tool_start(
        self, serialized: Optional[Dict[str, Any]], input_str: str, **kwargs: Any
    ) -> None:
        """Check a tool call before execution."""
        tool_name: str = (serialized or {}).get("name") or kwargs.get("name") or "unknown"
        inputs = kwargs.get("inputs")
        if not isinstance(inputs, dict):
            # A tool with one plain text argument. Tool Guard looks arguments up by
            # name, and which one this is depends on the tool, so offer them all.
            inputs = {key: input_str for key in ("input", "command", "path", "url")}
        shield = self._get_shield()
        try:
            decision = shield.check_tool_call_sync(
                tool_name, inputs, session_id=self._session_id
            )
            self._maybe_raise(decision, f"tool '{tool_name}'")
        except SecurityError:
            raise
        except Exception:
            logger.exception("[ZugaShield] on_tool_start error for '%s' — fail-open", tool_name)

    # ------------------------------------------------------------------
    # Layer 5: Exfiltration Guard, before the output reaches the caller
    # ------------------------------------------------------------------

    def on_llm_end(self, response: Any, **kwargs: Any) -> None:
        """Check LLM output for sensitive data before it reaches the caller."""
        shield = self._get_shield()
        try:
            # LangChain LLMResult has .generations: List[List[Generation]]
            for generations in getattr(response, "generations", None) or []:
                for generation in generations:
                    text = getattr(generation, "text", "")
                    if not text:  # e.g. a reply that only calls tools
                        continue
                    decision = shield.check_output_sync(
                        text, context={"source": "llm_output", "session_id": self._session_id}
                    )
                    self._maybe_raise(decision, "LLM output")
        except SecurityError:
            raise
        except Exception:
            logger.exception("[ZugaShield] on_llm_end error — fail-open")


def _model_name(serialized: Optional[Dict[str, Any]]) -> str:
    return str(((serialized or {}).get("id") or ["unknown"])[-1])
