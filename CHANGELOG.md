# Changelog

All notable changes to ZugaShield will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.4] - unreleased

Some calls now get a different answer than in 1.2.3. If you act on
`decision.verdict`, read "Changed" before you upgrade.

### Fixed

- Threat levels were compared by their letters, so "critical" counted as less
  than "medium". Several checks therefore never blocked a CRITICAL threat (for
  example a payment over the limit got CHALLENGE), and `max_threat_level` could
  name the wrong level. Levels are now ranked by severity.
- `check_prompt`, `check_output` and `check_tool_call` answered ALLOW when a
  layer had asked for SANITIZE or CHALLENGE. They now return the strongest
  verdict, all threats, and the cleaned text in `sanitized_input`.
- The LangChain, LlamaIndex and MCP add-ons called the shield with argument
  names it does not have, and swallowed or raised the error. LangChain and
  LlamaIndex checked nothing. All three now work and are tested through the
  real frameworks, plain and async, completion and chat.
- `from zugashield.integrations import llamaindex` failed with a recursion error.
- LangChain chat models are checked message by message. System messages and the
  model's own earlier answers are not checked as user input.
- The anomaly detector read its timestamps in local time. East of UTC a chain
  attack was never seen; west of UTC the time window was hours too long.
- Boolean environment variables accept "on".
- With `strict_layers` on (new, `ZUGASHIELD_STRICT_LAYERS`), a shield that is
  missing an enabled layer refuses to start, also from the add-ons.

### Changed

- A CHALLENGE verdict reaches your code (`decision.requires_approval`). The web
  middlewares and add-ons still stop only on BLOCK and QUARANTINE, and log it.
- A broken rate limit (PM-RATE for requests, MS-RATE for memory writes) is
  BLOCK. Both said CHALLENGE, and only blocked because of the letter bug.
- A session over the anomaly score limit gets CHALLENGE at HIGH and BLOCK at
  CRITICAL, as the docs say. The letter bug made it BLOCK at HIGH too. Set
  `strict_mode` to keep blocking there. The same goes for a memory write that
  matches a MEDIUM signature.
- The LangChain and LlamaIndex handlers use a session of their own when you give
  no `session_id`. They all shared one called "default", so one user's attack
  counted against every other user.
- A LOW perimeter threat, such as a non-ASCII header, no longer gives a 403.
- With `strict_mode` on, the perimeter, memory and anomaly checks block from
  MEDIUM.
- The coverage tests use the held-out test part of their datasets. The 88.7%
  recall in the older docs was measured on data the model was trained on; on
  held-out data it is 47% (28 of 60), with 0 of 56 false alarms.
- A release now runs the tests before it publishes.

### Removed

- The `update_config` tool of the MCP server. It always failed, and an agent
  must not be able to switch off its own guard.
- The OpenClaw plugin and the promptfoo test setup. Both are still in git.

## [1.2.3] - 2026-10-09

### Fixed

- The bundled TF-IDF model did not work on Python 3.10. It had been saved by
  scikit-learn 1.8.0, which only exists for Python >= 3.11. On 3.10 pip
  resolves scikit-learn 1.7.x: the pickle still loaded, `predict_proba` raised
  `'LogisticRegression' object has no attribute 'multi_class'` (1.8 removed
  that parameter), the canary check refused the model, and the ML layer ran
  silently disabled behind a single log warning. The same weights are now
  re-serialized with scikit-learn 1.7.2 and verified to score identically on
  1.5.2, 1.6.1, 1.7.2 and 1.8.0 (the file is 2.8 MB instead of 4.3 MB because
  the vocabulary indexes are plain ints). `integrity.json` carries the new
  hash, the bundle's metadata records `sklearn_version` and `python_version`,
  and `tests/unit/test_bundled_model.py` turns a model that fails to load into
  a red CI job on every Python in the matrix. The `ml-light` extra now requires
  `scikit-learn>=1.5`: 1.4 cannot read the bundle (it could not read the old
  one either, it just failed quietly).
- scikit-learn's version-mismatch warning on model load now goes to the
  `zugashield` logger at INFO instead of stderr. The bundled model is saved
  with the oldest supported scikit-learn on purpose, so the warning fires on
  most installs; the hash and canary checks are the real verification.

### Security

- Every Hugging Face Hub download in the ML scripts is pinned to a commit hash
  (`zugashield/ml/hub_pins.py`): the 9 training datasets in `train_tfidf.py`,
  the 10 dataset loads in `benchmark_configs.py`, the corpus in `distill.py`,
  and the ONNX model and tokenizer fetched by `zugashield-ml download`. An
  unpinned download trains or ships whatever the repo owner has pushed since.
  Bandit flagged 12 of these as B615 (CWE-494) and the weekly Security Scan was
  red; `train_tfidf.py`'s 9 were invisible to Bandit because `load_dataset` is
  passed in as an argument there. `python -m zugashield.ml.hub_pins` compares
  each pin with the Hub's current `main`.
- The Security Scan workflow now runs on pushes to `master`. It was wired to a
  `main` branch that does not exist, so it only ever ran on the Monday schedule.

## [1.2.2] - 2026-09-27

First PyPI publish of the 1.2 line. v1.2.0 and v1.2.1 were tagged and got
GitHub Releases, but their PyPI uploads failed (no Trusted Publisher was
registered), so PyPI stayed on 1.0.2. Everything listed under 1.2.1 and 1.2.0
ships to PyPI for the first time in this release.

### Fixed

- The `feed` extra (and therefore `all`) could not be installed: it required
  `minisign>=0.3.0`, and the newest `minisign` on PyPI is 0.1.0. It now requires
  `cryptography`, which is the backend `zugashield.feed.signer` already tries
  first. The optional `minisign` fallback in the signer is unchanged.
- The `mcp` extra now caps `mcp<2`. The MCP SDK 2.x removed the low-level
  `Server.list_tools()` decorator that `zugashield_mcp.server` uses, so an
  uncapped install pulled `mcp` 2.x and `zugashield-mcp` crashed on startup.
  Porting the server to the 2.x API is a separate change.
- Project URLs on the PyPI page pointed at the old `Zuga-luga` org, a `main`
  branch that does not exist, and an unregistered `zugashield.dev` docs domain.
  They now point at `Zuga-Technologies/ZugaShield` on `master`.
- Release pipeline: a GitHub Release is now only created after the PyPI publish
  succeeds, and a failed release opens a `release-failure` issue (#19).

## [1.2.1] - 2026-08-07

### Fixed

- Author/maintainer metadata corrected across `pyproject.toml`, `mkdocs.yml`,
  and `GOVERNANCE.md`: earlier boilerplate misattributed the project to an
  unrelated person and referenced a nonexistent contact domain. The project
  is by Zuga Technologies; security contact is buga@zugabot.ai and
  justin@zugabot.ai as in SECURITY.md. The v1.2.0 GitHub Release artifacts
  carry the old metadata; v1.2.1 supersedes them and is the version intended
  for PyPI. No code or signature changes.

## [1.2.0] - 2026-08-07

### Added

**Hardening**
- TR39 homoglyph detection via the `confusable-homoglyphs` library (7000+ Unicode confusable pairs)
- MCP tool definition scanning (CVE-2025-53773)
- Memory session isolation + provenance tracking (`source_trust` column)
- Red-team test suite: 72 adversarial tests

### Changed

- Signature catalog metadata reconciled with the actual signature files (#16):
  `total_signatures` corrected 135 -> 152, missing `indirect_injection`
  category (16 signatures) added, severity split re-tallied
  (55 critical / 75 high / 19 medium / 3 low). No signatures added or removed.

### Fixed

- Signature integrity verification no longer fails on healthy checkouts.
  Two causes fixed: the #16 metadata reconciliation left a stale hash for
  `catalog_version.json`, and all manifest hashes were line-ending-dependent
  (CRLF on Windows checkouts vs LF elsewhere, via `core.autocrlf`), so the
  tamper check could only ever pass on a checkout with matching line
  endings. `.gitattributes` already pins these files to LF; `integrity.json`
  now stores hashes of those canonical LF bytes. Also added the
  previously untracked `indirect_injection.json` to the manifest so every
  loaded signature file is integrity-verified.
- Audit logger docstrings no longer claim database persistence that does not
  exist (#15). `ShieldAuditLogger` is now accurately documented as a volatile
  in-memory ring buffer that stores events for non-ALLOW verdicts only, with
  counters covering all decisions. Durable persistence remains an open
  product decision tracked in #15's follow-up discussion.

## [1.1.0] - 2026-02-17

### Added

**ML Detection Layer (TF-IDF v2.0)**
- TF-IDF + Logistic Regression classifier trained on 9 public datasets (~20,000+ samples)
- 6 heuristic features: override keyword density, few-shot pattern count, special token density, repeated token indicator, imperative sentence density, second-person pronoun ratio
- Datasets: deepset/prompt-injections, Lakera/gandalf, rubend18/ChatGPT-Jailbreak, JailbreakBench/JBB-Behaviors, jackhhao/jailbreak-classification, reshabhs/SPML, Lakera/mosscap (DEF CON 31), xTRam1/safe-guard, qualifire/prompt-injections-benchmark
- Optional ONNX DeBERTa tier for higher accuracy (`pip install zugashield[ml]`)
- CLI: `zugashield-ml download`, `zugashield-ml info`, `zugashield-ml download --model prompt-guard-22m`

**ML Supply Chain Hardening**
- SHA-256 hash verification of model files at load time (integrity.json + sidecar files)
- Canary validation: 3 hardcoded behavioral smoke tests run after every model load
- Model version pinning via `ZUGASHIELD_ML_MODEL_VERSION` config
- Dual format support: v1.0 Pipeline (legacy) and v2.0 dict bundle with metadata

**New Optional Layers**
- CoT Auditor: chain-of-thought trace auditing for deceptive reasoning patterns
- MCP Guard: MCP protocol security — tool definition integrity, schema validation
- Code Scanner: LLM-generated code safety scanning (regex fast path + optional Semgrep)

**Framework Integrations**
- Starlette: base ASGI middleware with path exclusion and fail-closed mode
- CrewAI: tool wrapper with shield check
- LlamaIndex: callback handler

**Testing**
- Performance benchmarks: latency SLAs (<15ms per check), throughput (100 prompts), catalog load time
- Framework adapter integration tests (FastAPI, Flask, Starlette, LangChain, MCP, Approval)
- ML detector tests: hash verification, canary validation, version pinning, heuristic features

### Changed

- TF-IDF model retrained with optimized hyperparameters (C=50, ngram_range=(2,6), max_features=100K)
- Detection improvement: deepset recall 25% -> 88.7%, gandalf 99% -> 100%, 0% false positives
- 3-round systematic benchmark across 30+ configurations to find optimal training parameters

### Fixed

- `SecurityError` in `threat_catalog.py` was raised but never defined — added exception class
- Integrity verification now skips metadata sections (prefixed with `_`) in integrity.json

## [0.1.0] - 2026-02-17

First public release — extracted from Zugabot's internal security system into a standalone, zero-dependency package.

### Added

**Core Architecture**
- 7-layer defense system: Perimeter, Prompt Armor, Tool Guard, Memory Sentinel, Exfiltration Guard, Anomaly Detector, Wallet Fortress
- 5-verdict decision system: ALLOW, SANITIZE, CHALLENGE, QUARANTINE, BLOCK
- Fail-closed mode (`fail_closed=True`) — layers return BLOCK on unhandled exceptions
- Frozen `ShieldConfig` dataclass — immutable after construction, prevents runtime tampering
- Builder pattern: `ZugaShield.builder().fail_closed().enable_layers(...).build()`
- Sync wrappers for every async method (`check_prompt_sync`, etc.)
- Event hooks: `@shield.on_threat()`, `@shield.on_block`
- Custom layer registration: `shield.register_layer(MyLayer())`

**Threat Catalog**
- 150+ curated threat signatures across 11 categories
- Pre-compiled regex patterns for <1ms matching
- SHA-256 integrity verification of signature files on load
- Versioned catalog with update tracking

**Layer 1: Perimeter**
- HTTP method and content-type validation
- Request size limits with configurable thresholds
- Rate limiting per session and per endpoint
- Configurable sensitive endpoints (no longer hardcoded)

**Layer 2: Prompt Armor** (crown jewel — 10 detection strategies)
- Compiled regex catalog matching (150+ patterns)
- Spotlighting for indirect injection detection
- Nested encoding decode (base64, hex, ROT13)
- Unicode homoglyph analysis with ~200 confusable pairs
- Invisible character and zero-width detection
- ASCII art bypass detection via entropy analysis
- Context window flooding detection
- Few-shot poisoning detection
- GlitchMiner token detection (Shannon entropy per word)
- Document embedding detection (CSS hiding patterns)
- Multi-turn crescendo tracking

**Layer 3: Tool Guard**
- SSRF detection (localhost, metadata endpoints, DNS rebinding, decimal IP)
- Command injection and path traversal prevention
- Environment variable injection blocking
- Configurable tool risk matrix (no longer hardcoded tool names)
- Per-tool rate limiting with approval requirements

**Layer 4: Memory Sentinel**
- Memory write poisoning detection (embedded instructions, sleeper commands)
- Memory recall validation with provenance tagging
- RAG pre-ingestion document scanning (imperative detection, CSS hiding)

**Layer 5: Exfiltration Guard**
- 70+ secret patterns (API keys, private keys, JWTs, AWS credentials)
- PII detection (emails, SSNs, credit cards)
- Canary token leak detection
- DNS exfiltration monitoring (subdomain depth, entropy analysis)
- Markdown image exfiltration blocking
- Fixed egress allowlist — exact domain matching, explicit wildcard opt-in

**Layer 6: Anomaly Detector**
- Session risk scoring with behavioral baselines
- Cross-layer event correlation
- Non-decaying lifetime score (floor at 20% of peak)
- Cross-session cumulative scoring

**Layer 7: Wallet Fortress**
- Transaction limit enforcement
- Mixer/tumbler address detection
- Dangerous function signature blocking (approve unlimited, drain, transferOwnership)

**Optional Layers**
- LLM Judge: Provider-agnostic deep analysis (Anthropic, OpenAI, LiteLLM)
- Code Scanner: LLM-generated code safety scanning (regex fast path + optional Semgrep)
- CoT Auditor: Chain-of-thought trace auditing for deceptive reasoning
- MCP Guard: MCP protocol security — tool definition integrity, schema validation

**Multimodal**
- Image metadata injection detection (EXIF, alt-text)
- OCR text injection scanning
- Configurable degradation mode when Pillow is not installed

**Integrations**
- FastAPI: middleware + dashboard router (status, audit, config, catalog endpoints)
- Flask: `ZugaShieldFlask` extension + blueprint
- Starlette: base ASGI middleware
- LangChain: `ZugaShieldCallbackHandler`
- LlamaIndex: callback handler
- CrewAI: tool wrapper with shield check
- MCP: server with 9 scanning tools
- Abstract `ApprovalProvider` for human-in-the-loop (Slack, email, custom UI)

**Developer Experience**
- Zero required dependencies — runs with stdlib only
- `pip install zugashield` — works out of the box
- Full type annotations with `py.typed` marker
- 329 tests (unit, red team, integration, benchmarks)
- CI: ruff lint, mypy strict, pytest on Python 3.10/3.11/3.12

### Security Fixes (from internal audit)

- **Fail-closed mode**: Unhandled layer exceptions now return BLOCK instead of silently passing
- **Immutable config**: `ShieldConfig` is frozen — no runtime mutation
- **Signature integrity**: SHA-256 verification prevents tampered signature files
- **Egress allowlist hardening**: Exact domain matching replaces `endswith()` to prevent subdomain bypass
- **Rate limit persistence**: Global rate tracking survives session resets
- **Lifetime anomaly score**: Non-decaying floor prevents patience attacks
- **Expanded homoglyphs**: ~200 confusable pairs (up from 27)

[1.1.0]: https://github.com/Zuga-luga/ZugaShield/releases/tag/v1.1.0
[0.1.0]: https://github.com/Zuga-luga/ZugaShield/releases/tag/v0.1.0
