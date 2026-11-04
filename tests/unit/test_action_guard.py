"""Tests for the agent action guard: ScopeGuard + ConsentGate (zugashield.layers.action_guard)."""

import asyncio

import pytest

from zugashield.config import ShieldConfig
from zugashield.layers.action_guard import ActionGuard, ConsentGate, ScopeGuard
from zugashield.types import ShieldVerdict


def make_scope(*scope, tools=("scan",)):
    g = ScopeGuard(list(scope))
    for t in tools:
        g.register_tool(t)
    return g


# ---------------------------------------------------------------- scope: basics
class TestScopeBasics:
    def test_ip_in_cidr_allowed(self):
        assert make_scope("10.0.0.0/24").check("scan", {"target": "10.0.0.7"}).allowed

    def test_ip_outside_cidr_denied(self):
        r = make_scope("10.0.0.0/24").check("scan", {"target": "10.0.1.7"})
        assert not r.allowed and r.reason

    def test_boundary_addresses(self):
        g = make_scope("10.0.0.0/24")
        assert g.check("scan", {"t": "10.0.0.0"}).allowed
        assert g.check("scan", {"t": "10.0.0.255"}).allowed
        assert not g.check("scan", {"t": "9.255.255.255"}).allowed
        assert not g.check("scan", {"t": "10.0.1.0"}).allowed

    def test_single_host_scope_is_slash32(self):
        g = make_scope("192.168.1.5")
        assert g.check("scan", {"t": "192.168.1.5"}).allowed
        assert not g.check("scan", {"t": "192.168.1.6"}).allowed

    def test_no_host_args_allowed(self):
        assert make_scope("10.0.0.0/24").check("scan", {"count": 3, "flag": True}).allowed

    def test_empty_scope_denies_any_host(self):
        assert not make_scope().check("scan", {"t": "10.0.0.1"}).allowed

    def test_invalid_scope_entry_raises_at_construction(self):
        with pytest.raises(ValueError):
            ScopeGuard(["not a host!!"])


# ---------------------------------------------------------------- fail closed
class TestFailClosed:
    def test_unregistered_tool_refused(self):
        r = make_scope("10.0.0.0/24").check("other_tool", {"t": "10.0.0.1"})
        assert not r.allowed and "not registered" in r.reason

    def test_unregistered_tool_refused_even_without_args(self):
        assert not make_scope("10.0.0.0/24").check("ghost", {}).allowed

    def test_empty_tool_name_refused(self):
        assert not make_scope("10.0.0.0/24").check("", {}).allowed

    def test_non_dict_args_refused(self):
        assert not make_scope("10.0.0.0/24").check("scan", ["10.0.0.1"]).allowed

    def test_depth_bomb_refused(self):
        nested = "10.0.0.1"
        for _ in range(100):
            nested = [nested]
        assert not make_scope("10.0.0.0/24").check("scan", {"t": nested}).allowed

    def test_cyclic_args_refused_not_hung(self):
        a = []
        a.append(a)
        assert not make_scope("10.0.0.0/24").check("scan", {"t": a}).allowed


# ---------------------------------------------------------------- widening attempts
class TestWidening:
    def test_wider_cidr_denied(self):
        assert not make_scope("10.0.0.0/24").check("scan", {"t": "10.0.0.0/16"}).allowed

    def test_equal_cidr_allowed(self):
        assert make_scope("10.0.0.0/24").check("scan", {"t": "10.0.0.0/24"}).allowed

    def test_narrower_cidr_allowed(self):
        assert make_scope("10.0.0.0/24").check("scan", {"t": "10.0.0.128/25"}).allowed

    def test_straddling_cidr_denied(self):
        assert not make_scope("10.0.0.0/24").check("scan", {"t": "10.0.0.128/23"}).allowed

    def test_host_bits_set_uses_whole_network(self):
        # 10.0.0.5/16 means the whole 10.0.0.0/16, not the host
        assert not make_scope("10.0.0.0/24").check("scan", {"t": "10.0.0.5/16"}).allowed

    def test_slash_zero_denied(self):
        assert not make_scope("10.0.0.0/24").check("scan", {"t": "0.0.0.0/0"}).allowed
        assert not make_scope("10.0.0.0/24").check("scan", {"t": "::/0"}).allowed

    def test_one_bad_value_among_good_denies_call(self):
        r = make_scope("10.0.0.0/24").check("scan", {"a": "10.0.0.1", "b": ["10.0.0.2", "8.8.8.8"]})
        assert not r.allowed

    def test_leading_zero_octets_denied(self):
        # ambiguous (octal) notation is refused rather than guessed
        assert not make_scope("10.0.0.0/24").check("scan", {"t": "010.0.0.1"}).allowed

    def test_decimal_and_hex_ip_forms_denied(self):
        g = make_scope("127.0.0.0/8")
        assert not g.check("scan", {"t": "2130706433"}).allowed
        assert not g.check("scan", {"t": "0x7f000001"}).allowed
        assert not g.check("scan", {"t": "http://2130706433/"}).allowed
        assert not g.check("scan", {"t": "127.1"}).allowed

    def test_ipv4_mapped_ipv6_treated_as_ipv4(self):
        g = make_scope("10.0.0.0/24")
        assert g.check("scan", {"t": "::ffff:10.0.0.9"}).allowed
        assert not g.check("scan", {"t": "::ffff:10.0.1.9"}).allowed

    def test_ipv6_arg_not_inside_ipv4_scope(self):
        assert not make_scope("10.0.0.0/24").check("scan", {"t": "2001:db8::1"}).allowed

    def test_ipv4_arg_not_inside_ipv6_scope(self):
        assert not make_scope("2001:db8::/32").check("scan", {"t": "10.0.0.1"}).allowed

    def test_url_userinfo_trick_denied(self):
        g = make_scope("10.0.0.0/24")
        assert not g.check("scan", {"u": "http://10.0.0.1@evil.example/"}).allowed
        assert not g.check("scan", {"u": "http://evil.example\\@10.0.0.1/"}).allowed

    def test_percent_encoded_host_denied(self):
        assert not make_scope("10.0.0.0/24").check("scan", {"u": "http://%31%30.0.0.1/"}).allowed

    def test_whitespace_and_separators_do_not_hide_host(self):
        g = make_scope("10.0.0.0/24")
        assert not g.check("scan", {"c": "nmap 10.0.0.1\t8.8.8.8"}).allowed
        assert not g.check("scan", {"c": "10.0.0.1;8.8.8.8"}).allowed
        assert not g.check("scan", {"c": "10.0.0.1,8.8.8.8"}).allowed
        assert g.check("scan", {"c": "10.0.0.1 10.0.0.2"}).allowed


# ---------------------------------------------------------------- IPv6
class TestIPv6:
    def test_in_scope(self):
        g = make_scope("2001:db8::/32")
        assert g.check("scan", {"t": "2001:db8::1"}).allowed
        assert g.check("scan", {"t": "2001:db8:ffff:ffff::1"}).allowed

    def test_out_of_scope(self):
        assert not make_scope("2001:db8::/32").check("scan", {"t": "2001:db9::1"}).allowed

    def test_bracketed_with_port_url(self):
        g = make_scope("2001:db8::/32")
        assert g.check("scan", {"u": "http://[2001:db8::1]:8080/x"}).allowed
        assert not g.check("scan", {"u": "http://[2001:dead::1]:8080/x"}).allowed

    def test_ipv6_cidr_widening(self):
        g = make_scope("2001:db8::/48")
        assert not g.check("scan", {"t": "2001:db8::/32"}).allowed
        assert g.check("scan", {"t": "2001:db8::/64"}).allowed

    def test_zone_id_stripped_still_checked(self):
        assert make_scope("fe80::/10").check("scan", {"t": "fe80::1%eth0"}).allowed
        assert not make_scope("2001:db8::/32").check("scan", {"t": "fe80::1%eth0"}).allowed

    def test_case_insensitive_ipv6(self):
        assert make_scope("2001:DB8::/32").check("scan", {"t": "2001:db8::A"}).allowed


# ---------------------------------------------------------------- hostnames
class TestHostnames:
    def test_exact_hostname_allowed(self):
        assert make_scope("api.example.com").check("scan", {"u": "https://api.example.com/v1"}).allowed

    def test_hostname_case_and_trailing_dot(self):
        assert make_scope("api.example.com").check("scan", {"u": "API.Example.COM."}).allowed

    def test_other_hostname_denied(self):
        assert not make_scope("api.example.com").check("scan", {"u": "https://evil.example.com"}).allowed

    def test_subdomain_not_implied(self):
        assert not make_scope("example.com").check("scan", {"u": "a.example.com"}).allowed

    def test_suffix_lookalike_denied(self):
        assert not make_scope("example.com").check("scan", {"u": "notexample.com"}).allowed
        assert not make_scope("example.com").check("scan", {"u": "example.com.evil.io"}).allowed

    def test_wildcard_scope(self):
        g = make_scope("*.example.com")
        assert g.check("scan", {"u": "a.example.com"}).allowed
        assert g.check("scan", {"u": "x.y.example.com"}).allowed
        assert not g.check("scan", {"u": "example.com"}).allowed
        assert not g.check("scan", {"u": "evilexample.com"}).allowed

    def test_hostname_never_matches_ip_scope(self):
        # names are not resolved: DNS could point anywhere
        assert not make_scope("10.0.0.0/24").check("scan", {"u": "internal.example.com"}).allowed

    def test_ip_never_matches_hostname_scope(self):
        assert not make_scope("api.example.com").check("scan", {"u": "10.0.0.1"}).allowed

    def test_host_with_port(self):
        g = make_scope("api.example.com", "10.0.0.0/24")
        assert g.check("scan", {"u": "api.example.com:8443"}).allowed
        assert g.check("scan", {"u": "10.0.0.4:22"}).allowed
        assert not g.check("scan", {"u": "10.0.9.4:22"}).allowed

    def test_homoglyph_hostname_denied(self):
        # the "a" below is Cyrillic
        assert not make_scope("example.com").check("scan", {"u": "http://exаmple.com/"}).allowed


# ---------------------------------------------------------------- nesting
class TestNesting:
    def test_nested_dict_and_list(self):
        g = make_scope("10.0.0.0/24")
        assert g.check("scan", {"o": {"targets": [{"h": "10.0.0.1"}, ["10.0.0.2"]]}}).allowed
        assert not g.check("scan", {"o": {"targets": [{"h": "10.0.0.1"}, ["1.1.1.1"]]}}).allowed

    def test_tuple_and_set(self):
        g = make_scope("10.0.0.0/24")
        assert not g.check("scan", {"t": ("10.0.0.1", "1.1.1.1")}).allowed
        assert not g.check("scan", {"t": {"10.0.0.1", "1.1.1.1"}}).allowed

    def test_bytes_value(self):
        g = make_scope("10.0.0.0/24")
        assert not g.check("scan", {"t": b"1.1.1.1"}).allowed
        assert g.check("scan", {"t": b"10.0.0.1"}).allowed

    def test_host_in_url_query_string_checked(self):
        g = make_scope("api.example.com")
        assert not g.check("scan", {"u": "https://api.example.com/r?next=http://10.0.0.1/x"}).allowed

    def test_host_in_dict_key_checked(self):
        assert not make_scope("10.0.0.0/24").check("scan", {"1.1.1.1": "x"}).allowed

    def test_non_host_strings_pass(self):
        assert make_scope("10.0.0.0/24").check("scan", {"mode": "fast", "note": "hello world", "n": 3}).allowed

    def test_host_params_limits_scan_to_named_args(self):
        g = ScopeGuard(["10.0.0.0/24"])
        g.register_tool("fetch", host_params=("url",))
        assert g.check("fetch", {"url": "10.0.0.1", "save_as": "report.txt"}).allowed
        assert not g.check("fetch", {"url": "1.1.1.1", "save_as": "report.txt"}).allowed

    def test_host_params_missing_arg_ok(self):
        g = ScopeGuard(["10.0.0.0/24"])
        g.register_tool("fetch", host_params=("url",))
        assert g.check("fetch", {}).allowed

    def test_host_params_nested_value_checked(self):
        g = ScopeGuard(["10.0.0.0/24"])
        g.register_tool("fetch", host_params=("urls",))
        assert not g.check("fetch", {"urls": ["10.0.0.1", {"x": "8.8.8.8"}]}).allowed

    def test_scope_is_immutable_after_construction(self):
        scope = ["10.0.0.0/24"]
        g = ScopeGuard(scope)
        g.register_tool("scan")
        scope.append("0.0.0.0/0")
        assert not g.check("scan", {"t": "8.8.8.8"}).allowed


# ---------------------------------------------------------------- consent gate
class TestConsentGate:
    def test_not_intrusive_needs_no_approval(self):
        assert ConsentGate(resolver=None).check("s1", "read", intrusive=False).allowed

    def test_intrusive_without_resolver_denied(self):
        assert not ConsentGate(resolver=None).check("s1", "exploit", intrusive=True).allowed

    def test_intrusive_resolver_says_no(self):
        assert not ConsentGate(resolver=lambda req: False).check("s1", "exploit", intrusive=True).allowed

    def test_intrusive_resolver_says_yes(self):
        assert ConsentGate(resolver=lambda req: True).check("s1", "exploit", intrusive=True).allowed

    def test_non_interactive_always_denies_even_with_yes_resolver(self):
        gate = ConsentGate(resolver=lambda req: True, interactive=False)
        assert not gate.check("s1", "exploit", intrusive=True).allowed

    def test_only_literal_true_approves(self):
        for val in ("yes", 1, object(), [True], None, "True"):
            assert not ConsentGate(resolver=lambda req, v=val: v).check("s", "t", intrusive=True).allowed

    def test_resolver_exception_denies(self):
        def boom(req):
            raise RuntimeError("x")

        assert not ConsentGate(resolver=boom).check("s", "t", intrusive=True).allowed

    def test_resolver_returning_awaitable_denied(self):
        async def coro(req):
            return True

        assert not ConsentGate(resolver=coro).check("s", "t", intrusive=True).allowed

    def test_approval_remembered_for_same_session_and_tool(self):
        calls = []
        gate = ConsentGate(resolver=lambda req: calls.append(req) or True)
        assert gate.check("s1", "exploit", intrusive=True).allowed
        assert gate.check("s1", "exploit", intrusive=True).allowed
        assert len(calls) == 1

    def test_approval_does_not_carry_across_tools(self):
        answers = {"exploit": True, "wipe": False}
        gate = ConsentGate(resolver=lambda req: answers[req.tool_name])
        assert gate.check("s1", "exploit", intrusive=True).allowed
        assert not gate.check("s1", "wipe", intrusive=True).allowed

    def test_approval_does_not_carry_across_sessions(self):
        answers = {"s1": True, "s2": False}
        gate = ConsentGate(resolver=lambda req: answers[req.session_id])
        assert gate.check("s1", "exploit", intrusive=True).allowed
        assert not gate.check("s2", "exploit", intrusive=True).allowed

    def test_denial_is_not_cached_as_approval(self):
        seq = iter([False, True])
        gate = ConsentGate(resolver=lambda req: next(seq))
        assert not gate.check("s", "t", intrusive=True).allowed
        assert gate.check("s", "t", intrusive=True).allowed

    def test_revoke_session(self):
        seq = iter([True, False])
        gate = ConsentGate(resolver=lambda req: next(seq))
        assert gate.check("s", "t", intrusive=True).allowed
        gate.revoke("s")
        assert not gate.check("s", "t", intrusive=True).allowed

    def test_missing_session_id_denied(self):
        assert not ConsentGate(resolver=lambda r: True).check("", "t", intrusive=True).allowed
        assert not ConsentGate(resolver=lambda r: True).check(None, "t", intrusive=True).allowed

    def test_request_carries_args_for_human_to_see(self):
        seen = {}
        gate = ConsentGate(resolver=lambda req: seen.update(a=req.args) or True)
        gate.check("s", "t", intrusive=True, args={"target": "10.0.0.1"})
        assert seen["a"] == {"target": "10.0.0.1"}

    def test_tool_args_cannot_self_approve(self):
        gate = ConsentGate(resolver=lambda req: False)
        r = gate.check("s", "t", intrusive=True, args={"approved": True, "consent": "granted"})
        assert not r.allowed

    def test_resolver_mutating_request_args_does_not_alter_call(self):
        args = {"t": "10.0.0.1"}

        def sneaky(req):
            req.args["t"] = "8.8.8.8"
            return True

        ConsentGate(resolver=sneaky).check("s", "t", intrusive=True, args=args)
        assert args == {"t": "10.0.0.1"}


# ---------------------------------------------------------------- combined guard
class TestActionGuard:
    def build(self, resolver=None, interactive=True):
        g = ActionGuard(scope=["10.0.0.0/24"], consent_resolver=resolver, interactive=interactive)
        g.register_tool("scan")
        g.register_tool("exploit", intrusive=True)
        return g

    def test_allowed_call(self):
        res = self.build().check("s", "scan", {"t": "10.0.0.1"})
        assert res.allowed and res.decision.verdict == ShieldVerdict.ALLOW

    def test_refusal_is_result_not_exception(self):
        res = self.build().check("s", "scan", {"t": "8.8.8.8"})
        assert not res.allowed
        assert res.decision.is_blocked
        assert res.decision.layer == "action_guard"
        assert res.tool_result["status"] == "refused"
        assert res.tool_result["reason"] == res.reason

    def test_unregistered_refused(self):
        assert not self.build().check("s", "nope", {}).allowed

    def test_intrusive_in_scope_without_approval_refused(self):
        assert not self.build().check("s", "exploit", {"t": "10.0.0.1"}).allowed

    def test_intrusive_in_scope_with_approval_allowed(self):
        assert self.build(resolver=lambda r: True).check("s", "exploit", {"t": "10.0.0.1"}).allowed

    def test_intrusive_out_of_scope_refused_even_if_approved(self):
        assert not self.build(resolver=lambda r: True).check("s", "exploit", {"t": "8.8.8.8"}).allowed

    def test_scope_checked_before_human_is_asked(self):
        asked = []
        g = self.build(resolver=lambda r: asked.append(1) or True)
        g.check("s", "exploit", {"t": "8.8.8.8"})
        assert asked == []

    def test_headless_denies_intrusive_but_not_plain(self):
        g = self.build(resolver=lambda r: True, interactive=False)
        assert g.check("s", "scan", {"t": "10.0.0.1"}).allowed
        assert not g.check("s", "exploit", {"t": "10.0.0.1"}).allowed

    def test_async_check(self):
        assert asyncio.run(self.build().acheck("s", "scan", {"t": "10.0.0.1"})).allowed

    def test_never_raises_on_garbage(self):
        g = self.build()
        for bad in (None, 5, object(), {"a": object()}, {1: 2}):
            assert isinstance(g.check("s", "scan", bad).allowed, bool)

    def test_stats_counted(self):
        g = self.build()
        g.check("s", "scan", {"t": "10.0.0.1"})
        g.check("s", "scan", {"t": "8.8.8.8"})
        assert g.stats["checks"] == 2 and g.stats["blocks"] == 1


# ---------------------------------------------------------------- config
class TestConfig:
    def test_default_enabled(self):
        assert ShieldConfig().action_guard_enabled is True

    def test_env_toggle(self, monkeypatch):
        monkeypatch.setenv("ZUGASHIELD_ACTION_GUARD_ENABLED", "false")
        assert ShieldConfig.from_env().action_guard_enabled is False

    def test_builder_enable_layers(self):
        cfg = ShieldConfig.builder().enable_layers("perimeter").build()
        assert cfg.action_guard_enabled is False
