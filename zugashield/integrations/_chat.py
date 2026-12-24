"""Which messages of a chat an add-on should check (LangChain, LlamaIndex)."""

from __future__ import annotations

import hashlib
from collections import OrderedDict
from typing import Any, Iterable, List

# The developer's own words, and the model's (checked as output already).
_TRUSTED_ROLES = {"system", "developer", "ai", "assistant", "chatbot", "model"}

_MAX_REMEMBERED = 2048


def _role(message: Any) -> str:
    role = getattr(message, "role", None)  # LlamaIndex, and LangChain's ChatMessage
    if role is None:
        role = getattr(message, "type", "")  # LangChain: human, ai, system, tool, ...
    name = str(getattr(role, "value", role)).lower()
    return name.removesuffix("messagechunk")


def _text(message: Any) -> str:
    content = getattr(message, "content", message)
    if isinstance(content, (str, list, tuple)):
        return "\n".join(_strings(content))
    return "" if content is None else str(content)


def _strings(content: Any) -> List[str]:
    """The text in content blocks, also inside a tool_result block. Images are skipped."""
    if isinstance(content, str):
        return [content]
    if isinstance(content, dict):
        return _strings(content.get("text")) + _strings(content.get("content"))
    if isinstance(content, (list, tuple)):
        return [s for block in content for s in _strings(block)]
    return []


class ChatFilter:
    """
    Picks the messages worth checking out of a full chat history.

    Skips system and model messages. A chat app sends the whole history again on
    every turn, so older messages that already passed are skipped too: counting
    them again each turn would push the multi-turn checks into blocking a normal
    long chat. The newest message is always checked.
    """

    def __init__(self) -> None:
        self._passed: OrderedDict[str, None] = OrderedDict()

    @staticmethod
    def _key(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()

    def to_check(self, messages: Iterable[Any]) -> List[str]:
        """The texts to check, oldest first."""
        texts = [_text(m) for m in messages if _role(m) not in _TRUSTED_ROLES]
        texts = [t for t in texts if t.strip()]
        return [t for t in texts[:-1] if self._key(t) not in self._passed] + texts[-1:]

    def remember(self, text: str) -> None:
        """Note a message that was checked and not blocked."""
        self._passed[self._key(text)] = None
        while len(self._passed) > _MAX_REMEMBERED:
            self._passed.popitem(last=False)
