"""
ZugaShield - Layer 12: Action Guard
====================================

Tool-layer checks that run OUTSIDE the model, before a tool executes:

1. ScopeGuard  - the caller declares an authorized scope (hostnames, IPs,
   CIDR ranges, IPv4 and IPv6). Every host-carrying argument of a tool call,
   including values nested in lists/dicts, must sit entirely inside it.
   A tool that was never registered is refused (fail closed).
2. ConsentGate - tools marked intrusive are denied unless a human approved
   this session, through a resolver the model cannot reach. No resolver, or a
   non-interactive run, means no. Approval is per (session, tool) only.

A refusal is returned as a GuardResult (with a ShieldDecision and a ready-made
tool_result dict to hand back to the model), never raised, so the agent keeps
working inside the boundary.

Names are never resolved: a hostname passes only if the scope lists that
hostname (or a wildcard covering it), because DNS can point anywhere.
"""

from __future__ import annotations

import copy
import inspect
import ipaddress
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Optional, Set, Tuple, Union

from zugashield.types import (
    ShieldDecision,
    ThreatCategory,
    ThreatLevel,
    allow_decision,
    block_decision,
)

logger = logging.getLogger(__name__)

LAYER_NAME = "action_guard"

_MAX_DEPTH = 16
_MAX_VALUES = 10_000
_IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOSTNAME_RE = re.compile(rf"^{_LABEL}(?:\.{_LABEL})+$")
_SINGLE_LABEL_RE = re.compile(rf"^{_LABEL}$")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*$")
_SPLIT_RE = re.compile(r"[\s,;\"'<>|=&?#]+")
_BAD_AUTHORITY_RE = re.compile(r"[\\\x00-\x20\x7f]")
_HEX_INT_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")


class _Deny(Exception):
    """Internal: a value cannot be proven inside scope."""


# =============================================================================
# Result object
# =============================================================================


@dataclass
class GuardResult:
    """Outcome of a guard check. Refusals are values, not exceptions."""

    allowed: bool
    reason: str = ""
    decision: ShieldDecision = field(default_factory=lambda: allow_decision(LAYER_NAME))

    @property
    def tool_result(self) -> Dict[str, Any]:
        """Dict to return to the model in place of the tool's output."""
        if self.allowed:
            return {"status": "allowed"}
        return {"status": "refused", "reason": self.reason}


def _allow() -> GuardResult:
    return GuardResult(allowed=True, decision=allow_decision(LAYER_NAME))


def _refuse(category: ThreatCategory, reason: str, evidence: str = "") -> GuardResult:
    return GuardResult(
        allowed=False,
        reason=reason,
        decision=block_decision(
            LAYER_NAME,
            category,
            ThreatLevel.HIGH,
            reason,
            evidence[:120],
            confidence=1.0,
        ),
    )


# =============================================================================
# Host parsing
# =============================================================================


def _unmap(net: _IPNet) -> _IPNet:
    """Treat IPv4-mapped IPv6 (::ffff:a.b.c.d) as the IPv4 it is."""
    if isinstance(net, ipaddress.IPv6Network):
        mapped = ipaddress.IPv6Network("::ffff:0:0/96")
        if net.subnet_of(mapped):
            base = net.network_address.ipv4_mapped
            if base is not None:
                return ipaddress.IPv4Network((base, net.prefixlen - 96))
    return net


def _parse_ip_or_net(text: str) -> Optional[_IPNet]:
    """Parse an IP or CIDR into a network. None if it is not one. Never widens a host."""
    t = text
    if ":" in t and "%" in t:  # IPv6 zone id
        t = t.split("%", 1)[0]
    try:
        if "/" in t:
            net: _IPNet = ipaddress.ip_network(t, strict=False)
        else:
            net = ipaddress.ip_network(ipaddress.ip_address(t))
    except ValueError:
        return None
    return _unmap(net)


def _norm_hostname(name: str) -> str:
    name = name.strip().rstrip(".").lower()
    if not name.isascii():
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            raise _Deny(f"hostname not representable: {name!r}")
    return name


def _is_ambiguous_ipv4(text: str) -> bool:
    """True for numeric forms a resolver might read as an address (octal, hex, short, integer)."""
    import socket

    try:
        socket.inet_aton(text)
    except (OSError, ValueError, UnicodeError):
        return False
    return True


Host = Union[_IPNet, str]


def _parse_hostport(hostport: str, *, strict: bool) -> Optional[Host]:
    """
    Parse ``host``, ``host:port``, ``[v6]`` or ``[v6]:port``.

    strict=True (inside a URL authority): anything unparseable raises _Deny.
    strict=False (bare token): returns None when the token is not host-like.
    """

    def fail(msg: str) -> Optional[Host]:
        if strict:
            raise _Deny(msg)
        return None

    if not hostport:
        return fail("empty host")
    host = hostport
    if host.startswith("["):
        end = host.find("]")
        if end == -1:
            return fail("unterminated IPv6 bracket")
        rest = host[end + 1 :]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            return fail("bad port")
        net = _parse_ip_or_net(host[1:end])
        if net is None or "/" in host[1:end]:
            return fail("bad IPv6 literal")
        return net
    colons = host.count(":")
    if colons == 1:
        h, port = host.split(":", 1)
        if not port.isdigit():
            return fail("bad port")
        host = h
    elif colons > 1:
        net = _parse_ip_or_net(host)
        return net if net is not None else fail("bad IPv6 literal")
    if not host:
        return fail("empty host")

    net = _parse_ip_or_net(host)
    if net is not None:
        return net
    # Not a canonical IP. Numeric look-alikes are ambiguous: refuse, never guess.
    if _HEX_INT_RE.match(host) or (host.replace(".", "").isdigit() and "." in host):
        return _ambiguous()
    if _is_ambiguous_ipv4(host):
        if strict or (host.isdigit() and len(host) >= 8):
            return _ambiguous()

    norm = _norm_hostname(host)
    if _HOSTNAME_RE.match(norm):
        # last label must contain a letter, else it is a number-ish thing (1.2.3.4.5)
        if any(c.isalpha() for c in norm.rsplit(".", 1)[1]):
            return norm
        return _ambiguous()
    if _SINGLE_LABEL_RE.match(norm) and (strict or colons == 1) and not norm.isdigit():
        return norm if strict or norm == "localhost" else None
    return fail("not a valid host")


def _ambiguous() -> Optional[Host]:
    # a numeric look-alike is a host we cannot place: refuse, in URLs and bare tokens alike
    raise _Deny("ambiguous numeric address")


def _hosts_in_token(token: str) -> List[Host]:
    """Hosts carried by one whitespace-free token. Raises _Deny on anything unprovable."""
    out: List[Host] = []
    if "://" in token:
        scheme, rest = token.split("://", 1)
        # the scheme may be preceded by junk (e.g. 'next:http'); use the trailing scheme-like piece
        m = re.search(r"[a-zA-Z][a-zA-Z0-9+.-]*$", scheme)
        if not m or not _SCHEME_RE.match(m.group(0)):
            raise _Deny("malformed URL scheme")
        end = len(rest)
        for ch in "/?#":
            i = rest.find(ch)
            if i != -1:
                end = min(end, i)
        authority = rest[:end]
        if _BAD_AUTHORITY_RE.search(authority):
            raise _Deny("control or backslash character in URL authority")
        if authority == "":
            return out  # e.g. file:///path - no host carried
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]
        host = _parse_hostport(authority, strict=True)
        if host is not None:
            out.append(host)
        # URLs nested later in the same token (open redirect style) are separate tokens after the split,
        # but catch ones glued on without a separator too.
        if "://" in rest:
            out.extend(_hosts_in_token(_tail_url(rest)))
        return out

    t = token
    if "/" in t:
        net = _parse_ip_or_net(t)
        if net is not None:
            return [net]
        t = t.split("/", 1)[0]
    host = _parse_hostport(t, strict=False)
    if host is not None:
        out.append(host)
    return out


def _tail_url(rest: str) -> str:
    """Return the nested 'scheme://...' substring found inside a URL remainder."""
    i = rest.index("://")
    j = i
    while j > 0 and (rest[j - 1].isalnum() or rest[j - 1] in "+.-"):
        j -= 1
    return rest[j:]


def _hosts_in_string(value: str) -> List[Host]:
    hosts: List[Host] = []
    value = value.strip()
    if not value:
        return hosts
    if len(value) > 4096:
        raise _Deny("string argument too long to inspect")
    seen: Set[str] = set()
    candidates = [value] + [t for t in _SPLIT_RE.split(value) if t]
    for tok in candidates:
        if tok in seen:
            continue
        seen.add(tok)
        hosts.extend(_hosts_in_token(tok))
    return hosts


def _walk(value: Any, depth: int, path: Set[int], budget: List[int]) -> Iterable[str]:
    """Yield every string reachable in value. Raises _Deny on depth, cycles, or size."""
    if depth > _MAX_DEPTH:
        raise _Deny("argument nesting too deep")
    budget[0] -= 1
    if budget[0] < 0:
        raise _Deny("too many argument values")
    if value is None or isinstance(value, (bool, int, float)):
        return
    if isinstance(value, str):
        yield value
        return
    if isinstance(value, (bytes, bytearray)):
        yield bytes(value).decode("utf-8", errors="replace")
        return
    if isinstance(value, (dict, list, tuple, set, frozenset)):
        vid = id(value)
        if vid in path:
            raise _Deny("cyclic argument structure")
        path.add(vid)
        try:
            if isinstance(value, dict):
                for k, v in list(value.items()):
                    yield from _walk(k, depth + 1, path, budget)
                    yield from _walk(v, depth + 1, path, budget)
            else:
                for v in list(value):
                    yield from _walk(v, depth + 1, path, budget)
        finally:
            path.discard(vid)
        return
    yield str(value)


# =============================================================================
# Scope guard
# =============================================================================


@dataclass(frozen=True)
class _ToolSpec:
    intrusive: bool = False
    host_params: Optional[FrozenSet[str]] = None  # None = scan every argument


class ScopeGuard:
    """Checks that every host a tool call touches lies entirely inside a declared scope."""

    def __init__(self, scope: Iterable[str]) -> None:
        nets: List[_IPNet] = []
        names: Set[str] = set()
        wild: Set[str] = set()
        for raw in list(scope):
            if not isinstance(raw, str) or not raw.strip():
                raise ValueError(f"invalid scope entry: {raw!r}")
            entry = raw.strip()
            net = _parse_ip_or_net(entry)
            if net is not None:
                nets.append(net)
                continue
            low = entry.lower().rstrip(".")
            if low.startswith("*."):
                suffix = low[2:]
                if _HOSTNAME_RE.match(suffix) or _SINGLE_LABEL_RE.match(suffix):
                    wild.add(suffix)
                    continue
            elif _HOSTNAME_RE.match(low) or _SINGLE_LABEL_RE.match(low):
                names.add(low)
                continue
            raise ValueError(f"invalid scope entry: {raw!r}")
        self._nets: Tuple[_IPNet, ...] = tuple(nets)
        self._names: FrozenSet[str] = frozenset(names)
        self._wild: FrozenSet[str] = frozenset(wild)
        self._tools: Dict[str, _ToolSpec] = {}

    def register_tool(
        self,
        name: str,
        *,
        intrusive: bool = False,
        host_params: Optional[Iterable[str]] = None,
    ) -> None:
        """
        Register a tool. Unregistered tools are refused.

        host_params: if given, only those argument names are inspected for hosts
        (use for tools with file-name-like arguments such as 'report.txt').
        Default is to inspect every argument.
        """
        if not isinstance(name, str) or not name:
            raise ValueError("tool name must be a non-empty string")
        self._tools[name] = _ToolSpec(
            intrusive=bool(intrusive),
            host_params=frozenset(host_params) if host_params is not None else None,
        )

    def spec(self, name: Any) -> Optional[_ToolSpec]:
        return self._tools.get(name) if isinstance(name, str) else None

    def _in_scope(self, host: Host) -> bool:
        if isinstance(host, str):
            if host in self._names:
                return True
            return any(host.endswith("." + s) for s in self._wild)
        return any(host.version == s.version and host.subnet_of(s) for s in self._nets)  # type: ignore[arg-type]

    def check(self, tool_name: Any, args: Any) -> GuardResult:
        spec = self.spec(tool_name)
        if spec is None:
            return _refuse(
                ThreatCategory.TOOL_EXPLOITATION,
                f"tool {tool_name!r} is not registered with the scope guard",
                str(tool_name),
            )
        if not isinstance(args, dict):
            return _refuse(ThreatCategory.TOOL_EXPLOITATION, "tool arguments must be a mapping", type(args).__name__)
        try:
            if spec.host_params is None:
                roots: List[Any] = [args]
            else:
                roots = [args[k] for k in args if k in spec.host_params]
            budget = [_MAX_VALUES]
            for root in roots:
                for text in _walk(root, 0, set(), budget):
                    for host in _hosts_in_string(text):
                        if not self._in_scope(host):
                            return _refuse(
                                ThreatCategory.TOOL_EXPLOITATION,
                                f"target is outside the authorized scope: {host}",
                                f"{tool_name}: {host}",
                            )
        except _Deny as e:
            return _refuse(ThreatCategory.TOOL_EXPLOITATION, f"cannot verify target is in scope: {e}", str(tool_name))
        except Exception as e:  # fail closed on anything unexpected
            logger.exception("scope guard error")
            return _refuse(ThreatCategory.TOOL_EXPLOITATION, f"scope check failed: {type(e).__name__}", str(tool_name))
        return _allow()


# =============================================================================
# Consent gate
# =============================================================================


@dataclass
class ConsentRequest:
    """What the human resolver is shown. args is a private copy."""

    session_id: str
    tool_name: str
    args: Dict[str, Any] = field(default_factory=dict)


Resolver = Callable[[ConsentRequest], Any]


class ConsentGate:
    """
    Denies intrusive tools unless a human approved this session.

    The resolver is supplied by the host application (a prompt, a UI, a signed
    ticket check). Nothing in tool arguments or model output can reach it.
    Only the literal ``True`` counts as approval. Approval is remembered per
    (session, tool) and nowhere else.
    """

    def __init__(self, resolver: Optional[Resolver] = None, interactive: bool = True) -> None:
        self._resolver = resolver
        self._interactive = bool(interactive)
        self._approved: Set[Tuple[str, str]] = set()
        self._lock = threading.Lock()

    def revoke(self, session_id: str) -> None:
        with self._lock:
            self._approved = {k for k in self._approved if k[0] != session_id}

    def check(
        self,
        session_id: Any,
        tool_name: Any,
        *,
        intrusive: bool,
        args: Optional[Dict[str, Any]] = None,
    ) -> GuardResult:
        if not intrusive:
            return _allow()
        cat = ThreatCategory.PRIVILEGE_ESCALATION
        if not isinstance(session_id, str) or not session_id or not isinstance(tool_name, str) or not tool_name:
            return _refuse(cat, "intrusive tool needs a session id and tool name to be approved", str(tool_name))
        if not self._interactive or self._resolver is None:
            return _refuse(cat, f"intrusive tool {tool_name!r} denied: no human approval available", tool_name)
        key = (session_id, tool_name)
        with self._lock:
            if key in self._approved:
                return _allow()
        try:
            req = ConsentRequest(session_id, tool_name, copy.deepcopy(args) if args else {})
            answer = self._resolver(req)
        except Exception as e:
            logger.warning("consent resolver failed: %s", type(e).__name__)
            return _refuse(cat, f"intrusive tool {tool_name!r} denied: approval failed", tool_name)
        if inspect.isawaitable(answer):
            if inspect.iscoroutine(answer):
                answer.close()
            return _refuse(cat, f"intrusive tool {tool_name!r} denied: async resolver not supported", tool_name)
        if answer is not True:
            return _refuse(cat, f"intrusive tool {tool_name!r} denied: human did not approve", tool_name)
        with self._lock:
            self._approved.add(key)
        return _allow()


# =============================================================================
# Combined layer
# =============================================================================


class ActionGuard:
    """ScopeGuard + ConsentGate behind one call. Scope is checked first, so a human is never asked about an out-of-scope target."""

    LAYER_NAME = LAYER_NAME

    def __init__(
        self,
        scope: Iterable[str],
        consent_resolver: Optional[Resolver] = None,
        interactive: bool = True,
        config: Any = None,
    ) -> None:
        self._config = config
        self.scope = ScopeGuard(scope)
        self.consent = ConsentGate(consent_resolver, interactive)
        self.stats = {"checks": 0, "blocks": 0}

    def register_tool(
        self,
        name: str,
        *,
        intrusive: bool = False,
        host_params: Optional[Iterable[str]] = None,
    ) -> None:
        self.scope.register_tool(name, intrusive=intrusive, host_params=host_params)

    def check(self, session_id: Any, tool_name: Any, args: Any = None) -> GuardResult:
        if self._config is not None and not getattr(self._config, "action_guard_enabled", True):
            return _allow()
        start = time.perf_counter()
        self.stats["checks"] += 1
        try:
            result = self.scope.check(tool_name, {} if args is None else args)
            if result.allowed:
                spec = self.scope.spec(tool_name)
                result = self.consent.check(
                    session_id,
                    tool_name,
                    intrusive=bool(spec and spec.intrusive),
                    args=args if isinstance(args, dict) else None,
                )
        except Exception as e:  # never raise into the agent loop
            logger.exception("action guard error")
            result = _refuse(ThreatCategory.TOOL_EXPLOITATION, f"guard error: {type(e).__name__}", str(tool_name))
        result.decision.elapsed_ms = (time.perf_counter() - start) * 1000
        if not result.allowed:
            self.stats["blocks"] += 1
        return result

    async def acheck(self, session_id: Any, tool_name: Any, args: Any = None) -> GuardResult:
        return self.check(session_id, tool_name, args)
