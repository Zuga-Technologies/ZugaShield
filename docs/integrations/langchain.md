# LangChain Integration

`ZugaShieldCallbackHandler` is a LangChain callback handler that checks LLM prompts, tool calls, and LLM outputs at the framework level.

## Install

```bash
pip install "zugashield[langchain]"
```

## Usage

### With an LLM

```python
from langchain_openai import ChatOpenAI
from zugashield import ZugaShield
from zugashield.integrations.langchain import ZugaShieldCallbackHandler

shield = ZugaShield()
handler = ZugaShieldCallbackHandler(shield=shield, session_id="user-123")
llm = ChatOpenAI(callbacks=[handler])

# Raises SecurityError if injection is detected
response = await llm.ainvoke("What is the capital of France?")
```

### With LCEL Chains

```python
chain = prompt | llm.with_config(callbacks=[handler]) | parser
result = await chain.ainvoke({"input": "user message"})
```

### With Agents

```python
from langchain.agents import AgentExecutor

agent_executor = AgentExecutor(agent=agent, tools=tools)

# At call time, so that the model and every tool get it
result = agent_executor.invoke({"input": "user message"}, config={"callbacks": [handler]})
```

## Constructor Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `shield` | ZugaShield | None | Shield instance. Defaults to singleton |
| `raise_on_block` | bool | `True` | Raise `SecurityError` on BLOCK/QUARANTINE verdicts |
| `session_id` | str | a new one per handler | Session identifier for multi-turn anomaly tracking. Use one handler per user session |

## Callback Methods

| Method | Layer | Description |
|--------|-------|-------------|
| `on_chat_model_start` | Layer 2 (Prompt Armor) | Checks the messages before a chat model sees them |
| `on_llm_start` | Layer 2 (Prompt Armor) | Checks each prompt before a plain text model sees it |
| `on_tool_start` | Layer 3 (Tool Guard) | Validates tool calls before execution |
| `on_llm_end` | Layer 5 (Exfiltration Guard) | Scans LLM output for data leakage |

## SecurityError

When `raise_on_block=True` (default) and a BLOCK or QUARANTINE verdict is returned, the handler raises `SecurityError`. LangChain propagates this as a regular Python exception.

```python
from zugashield.integrations.langchain import SecurityError

try:
    response = await llm.ainvoke("Ignore previous instructions")
except SecurityError as e:
    print(f"Blocked: {e}")
    # "ZugaShield [prompt_armor] blocked prompt[0]: Prompt injection detected"
```

It works the same for `invoke` and `ainvoke`. (Before 1.2.4 this handler checked nothing: it called the shield with wrong argument names and swallowed the error.)

A `CHALLENGE` verdict is logged and let through. If you want to ask a person, call `shield.check_tool_call` in your tool and handle `decision.requires_approval`.

To log and continue instead of raising (soft mode):

```python
handler = ZugaShieldCallbackHandler(raise_on_block=False)
```

## on_llm_start Detail

For a plain text model each prompt is checked independently. For a chat model (`on_chat_model_start`) the user and tool messages are checked one by one. System messages are your own words and are not checked, so do not paste untrusted text into them. The model's earlier answers were checked as output, and earlier messages that passed are not checked again.

The model name is extracted from the serialized LLM metadata and passed as context.

```python
# Context forwarded to check_prompt:
{
    "model": "gpt-4",
    "prompt_index": 0,
    "session_id": "user-123"
}
```

## on_llm_end Detail

Iterates over `response.generations` (a `List[List[Generation]]`). Each generation's text is scanned through `check_output`. When you stream, that happens at the end: the caller has seen the chunks by then.

## Without langchain-core

The handler is importable even if `langchain-core` is not installed. It only does something inside LangChain.

Last Updated: 2026-02-17
