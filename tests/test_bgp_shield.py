from contextlib import contextmanager
import importlib.util
import json
import sys
import types
from pathlib import Path


@contextmanager
def raises(expected_exc):
    try:
        yield
    except expected_exc:
        return
    raise AssertionError(f"Expected {expected_exc.__name__} to be raised")


def load_bgp_env(
    netinfo_resp=(200, '{"status":"ok","data":{"asns":["13335"],"prefix":"1.1.1.0/24"}}'),
    rpki_map=None,
    chain_datetime="2026-12-07T02:00:00Z",
):
    genlayer_mod = types.ModuleType("genlayer")

    class _MockContract:
        pass

    class _MockTreeMap(dict):
        def __class_getitem__(cls, item):
            return cls

    class _MockDynArray(list):
        def __class_getitem__(cls, item):
            return cls

    class _MockAddress(str):
        pass

    class _MockU256(int):
        pass

    class _MockResponse:
        def __init__(self, status, body_str):
            self.status = status
            self.body = body_str.encode("utf-8")

    default_rpki = rpki_map or {
        "13335": (200, '{"status":"ok","data":{"status":"valid","validating_roas":[{"origin":"13335"}]}}'),
        "15169": (200, '{"status":"ok","data":{"status":"invalid_asn","validating_roas":[{"origin":"13335"}]}}'),
    }

    state = {
        "sender": "0x1111111111111111111111111111111111111111",
        "netinfo_resp": netinfo_resp,
        "rpki_map": dict(default_rpki),
        "contracts": {},
        "transfers": [],
        "datetime": chain_datetime,
    }

    def mock_get(url):
        if "network-info" in url:
            return _MockResponse(*state["netinfo_resp"])
        for asn_key, resp in state["rpki_map"].items():
            if f"resource={asn_key}&" in url:
                return _MockResponse(*resp)
        return _MockResponse(200, '{"status":"ok","data":{"status":"unknown","validating_roas":[]}}')

    class _ContractProxy:
        def __init__(self, addr):
            self.addr = str(addr)

        def view(self):
            return state["contracts"][self.addr]

        def emit_transfer(self, value, on="finalized"):
            state["transfers"].append((self.addr, int(value), on))

    class _PublicNs:
        def __init__(self):
            self.view = lambda fn: fn

        @property
        def write(self):
            def _dec(fn):
                return fn
            _dec.payable = lambda fn: fn
            return _dec

    gl_ns = types.SimpleNamespace()
    gl_ns.Contract = _MockContract
    gl_ns.public = _PublicNs()
    gl_ns.message = types.SimpleNamespace(sender_address=_MockAddress(state["sender"]), value=_MockU256(0))
    gl_ns.message_raw = {"datetime": state["datetime"]}
    gl_ns.nondet = types.SimpleNamespace(web=types.SimpleNamespace(get=mock_get))
    gl_ns.eq_principle = types.SimpleNamespace(strict_eq=lambda fn: fn())
    gl_ns.get_contract_at = lambda addr: _ContractProxy(addr)
    gl_ns.evm = types.SimpleNamespace(contract_interface=lambda cls: (lambda addr: _ContractProxy(addr)))

    genlayer_mod.gl = gl_ns
    genlayer_mod.TreeMap = _MockTreeMap
    genlayer_mod.DynArray = _MockDynArray
    genlayer_mod.Address = _MockAddress
    genlayer_mod.u256 = _MockU256
    sys.modules["genlayer"] = genlayer_mod

    root = Path(__file__).resolve().parents[1] / "contracts"
    so = importlib.util.spec_from_file_location("rpki_origin_oracle_mod", root / "rpki_origin_oracle.py")
    o_mod = importlib.util.module_from_spec(so)
    so.loader.exec_module(o_mod)

    sv = importlib.util.spec_from_file_location("route_protection_pool_mod", root / "route_protection_pool.py")
    v_mod = importlib.util.module_from_spec(sv)
    sv.loader.exec_module(v_mod)

    oracle = o_mod.RPKIOriginOracle()
    oracle.checks = {}
    oracle.check_ids = []
    o_addr = "0x00000000000000000000000000000000000000B1"
    state["contracts"][o_addr] = oracle

    pool = v_mod.RouteProtectionPool(o_addr)
    pool.pools = {}
    pool.pool_ids = []
    pool.withdrawable = {}

    def set_caller(addr, value_wei=0):
        gl_ns.message.sender_address = _MockAddress(addr)
        gl_ns.message.value = _MockU256(value_wei)

    def set_chain_time(dt_str):
        state["datetime"] = dt_str
        gl_ns.message_raw["datetime"] = dt_str

    return o_mod, v_mod, oracle, pool, state, set_caller, set_chain_time


def test_live_hijack_triggers_exact_pro_rata_rebate_with_zero_dust():
    # Live BGP shows AS15169 hijacking 1.1.1.0/24 (RPKI invalid_asn)
    hijacked_ni = (200, '{"status":"ok","data":{"asns":["13335","15169"],"prefix":"1.1.1.0/24"}}')
    _, _, oracle, pool, state, set_caller, set_time = load_bgp_env(
        netinfo_resp=hijacked_ni,
        chain_datetime="2026-12-07T02:00:00Z",
    )
    op = "0x1111111111111111111111111111111111111111"
    s1 = "0x2222222222222222222222222222222222222222"
    s2 = "0x3333333333333333333333333333333333333333"

    t0 = 1796608800  # 2026-12-07T02:00:00Z
    set_caller(op, 10**18)  # 1.0 GEN collateral
    pid = pool.open_protection_pool("1.1.1.0/24", 13335, t0, t0 + 3600, 10, 10**17)

    # Operator cannot self-subscribe
    set_caller(op, 10**17)
    with raises(ValueError):
        pool.subscribe(pid)

    # 2 subscribers with 1:2 fee ratio (0.1 GEN and 0.2 GEN -> total pool 1.3 GEN, non-divisible by 3)
    set_caller(s1, 10**17)
    assert pool.subscribe(pid) == 1
    set_caller(s2, 2 * 10**17)
    assert pool.subscribe(pid) == 2

    # Once subscribed, operator cannot cancel pool
    set_caller(op)
    with raises(ValueError):
        pool.cancel_unsubscribed_pool(pid)

    # Explicit audit check (suspected_asn > 0) CANNOT trigger live hijack rebate!
    set_caller(s1)
    c_audit = oracle.register_check("1.1.1.0/24", 13335, 15169)
    assert oracle.verify_route_origin(c_audit) == "RPKI_INVALID_AUDIT"
    with raises(ValueError):
        pool.trigger_hijack_rebate(pid, c_audit)

    # Live check during active window detects RPKI_INVALID_HIJACK -> pro-rata rebate
    set_time("2026-12-07T02:30:00Z")
    c_live = oracle.register_check("1.1.1.0/24", 13335, 0)
    assert oracle.verify_route_origin(c_live) == "RPKI_INVALID_HIJACK"
    assert pool.trigger_hijack_rebate(pid, c_live) == "HIJACK_REBATED"

    w1 = pool.get_withdrawable(s1)
    w2 = pool.get_withdrawable(s2)
    assert w1 + w2 == 13 * 10**17  # exact zero-dust wei conservation
    assert w2 > w1

    # Double trigger & clean expiry both blocked
    with raises(ValueError):
        pool.trigger_hijack_rebate(pid, c_live)

    set_caller(s1)
    assert pool.withdraw() == w1
    set_caller(s2)
    assert pool.withdraw() == w2
    with raises(ValueError):
        pool.withdraw()
    assert len(state["transfers"]) == 2
    inv = pool.get_accounting_invariant()
    assert inv["invariant_balanced"] is True
    assert inv["total_locked_wei"] == 0 and inv["total_withdrawable_wei"] == 0


def test_clean_expiry_requires_trusted_chain_time_past_end_epoch():
    _, _, oracle, pool, state, set_caller, set_time = load_bgp_env(chain_datetime="2026-12-07T02:00:00Z")
    op = "0x1111111111111111111111111111111111111111"
    s1 = "0x2222222222222222222222222222222222222222"

    t0 = 1796608800
    set_caller(op, 10**18)
    pid = pool.open_protection_pool("1.1.1.0/24", 13335, t0, t0 + 3600, 5, 10**17)
    set_caller(s1, 10**17)
    pool.subscribe(pid)

    # Valid RPKI check cannot trigger rebate
    c_ok = oracle.register_check("1.1.1.0/24", 13335, 0)
    assert oracle.verify_route_origin(c_ok) == "RPKI_VALID"
    with raises(ValueError):
        pool.trigger_hijack_rebate(pid, c_ok)

    # Early clean expiry before end_epoch rejected
    set_time("2026-12-07T03:00:00Z")  # exact end_epoch -> still rejected
    with raises(ValueError):
        pool.finalize_clean_expiry(pid)

    # 1 second past end_epoch -> operator collects collateral + fee
    set_time("2026-12-07T03:00:01Z")
    assert pool.finalize_clean_expiry(pid) == "EXPIRED_CLEAN"
    assert pool.get_withdrawable(op) == 11 * 10**17
    set_caller(op)
    assert pool.withdraw() == 11 * 10**17
    assert pool.get_accounting_invariant()["invariant_balanced"] is True


def test_unsubscribed_pool_safe_cancel_blocks_subsequent_subscription():
    _, _, _, pool, _, set_caller, _ = load_bgp_env(chain_datetime="2026-12-07T02:00:00Z")
    op = "0x1111111111111111111111111111111111111111"
    s1 = "0x2222222222222222222222222222222222222222"

    t0 = 1796608800
    set_caller(op, 5 * 10**17)
    pid = pool.open_protection_pool("1.1.1.0/24", 13335, t0, t0 + 3600, 5, 10**17)

    # Non-operator cannot cancel
    set_caller(s1)
    with raises(ValueError):
        pool.cancel_unsubscribed_pool(pid)

    set_caller(op)
    assert pool.cancel_unsubscribed_pool(pid) == "CANCELLED_REFUNDED"
    assert pool.get_withdrawable(op) == 5 * 10**17

    # Subscription after cancellation blocked; double cancel blocked
    set_caller(s1, 10**17)
    with raises(ValueError):
        pool.subscribe(pid)
    set_caller(op)
    with raises(ValueError):
        pool.cancel_unsubscribed_pool(pid)
    assert pool.withdraw() == 5 * 10**17
    assert pool.get_accounting_invariant()["invariant_balanced"] is True


def test_malformed_http200_and_non_ok_ripestat_status_seal_oracle_unavailable():
    bad_cases = [
        ((200, "<html>502</html>"), None, "netinfo_malformed_json"),
        ((200, '{"status":"error","data":{}}'), None, "netinfo_status_error"),
        ((503, "down"), None, "netinfo_http_503"),
        (
            (200, '{"status":"ok","data":{"asns":["13335"],"prefix":"1.1.1.0/24"}}'),
            {"13335": (200, "not-json")},
            "rpki_malformed_json",
        ),
        (
            (200, '{"status":"ok","data":{"asns":["13335"],"prefix":"1.1.1.0/24"}}'),
            {"13335": (200, '{"status":"ok","data":{"status":"bogus"}}')},
            "rpki_unexpected_state_bogus",
        ),
    ]
    for ni_r, rpki_m, expected_reason in bad_cases:
        _, _, oracle, _, _, set_caller, _ = load_bgp_env(netinfo_resp=ni_r, rpki_map=rpki_m)
        set_caller("0x2222222222222222222222222222222222222222")
        cid = oracle.register_check("1.1.1.0/24", 13335, 0)
        assert oracle.verify_route_origin(cid) == "ORACLE_UNAVAILABLE"
        assert oracle.get_check(cid)["reason"] == expected_reason


def test_out_of_window_hijack_check_cannot_trigger_pool():
    hijacked_ni = (200, '{"status":"ok","data":{"asns":["15169"],"prefix":"1.1.1.0/24"}}')
    _, _, oracle, pool, _, set_caller, set_time = load_bgp_env(
        netinfo_resp=hijacked_ni,
        chain_datetime="2026-12-07T02:00:00Z",
    )
    op = "0x1111111111111111111111111111111111111111"
    s1 = "0x2222222222222222222222222222222222222222"
    t0 = 1796608800

    # Check verified BEFORE pool start_epoch (t0 + 600)
    c_early = oracle.register_check("1.1.1.0/24", 13335, 0)
    assert oracle.verify_route_origin(c_early) == "RPKI_INVALID_HIJACK"

    set_caller(op, 10**18)
    pid = pool.open_protection_pool("1.1.1.0/24", 13335, t0 + 600, t0 + 3600, 5, 10**17)
    set_caller(s1, 10**17)
    pool.subscribe(pid)

    with raises(ValueError):
        pool.trigger_hijack_rebate(pid, c_early)


def test_fourth_invalid_origin_detected_not_truncated_and_limit_exceeded_fails_safe():
    """Regression: invalid 4th sorted live origin must trigger RPKI_INVALID_HIJACK; >8 origins -> ORACLE_UNAVAILABLE."""
    # Case A: 4 origins where the 4th sorted ASN (64500) is RPKI invalid_asn -> MUST NOT seal RPKI_VALID!
    four_origins_ni = (
        200,
        '{"status":"ok","data":{"asns":["13335","13336","13337","64500"],"prefix":"1.1.1.0/24"}}',
    )
    rpki_four = {
        "13335": (200, '{"status":"ok","data":{"status":"valid","validating_roas":[{"origin":"13335"}]}}'),
        "13336": (200, '{"status":"ok","data":{"status":"valid","validating_roas":[{"origin":"13336"}]}}'),
        "13337": (200, '{"status":"ok","data":{"status":"valid","validating_roas":[{"origin":"13337"}]}}'),
        "64500": (200, '{"status":"ok","data":{"status":"invalid_asn","validating_roas":[{"origin":"13335"}]}}'),
    }
    _, _, oracle, pool, _, set_caller, _ = load_bgp_env(
        netinfo_resp=four_origins_ni,
        rpki_map=rpki_four,
        chain_datetime="2026-12-07T02:00:00Z",
    )
    set_caller("0x2222222222222222222222222222222222222222")
    cid4 = oracle.register_check("1.1.1.0/24", 13335, 0)
    assert oracle.verify_route_origin(cid4) == "RPKI_INVALID_HIJACK"
    chk4 = oracle.get_check(cid4)
    assert chk4["live_asns"] == [13335, 13336, 13337, 64500]
    assert chk4["reason"] == "live_origin_as64500_invalid_asn"

    # Case B: > MAX_SUPPORTED_LIVE_ORIGINS (9 origins) -> fail closed as ORACLE_UNAVAILABLE (never truncate!)
    nine_origins_ni = (
        200,
        '{"status":"ok","data":{"asns":["1001","1002","1003","1004","1005","1006","1007","1008","64500"],"prefix":"1.1.1.0/24"}}',
    )
    _, _, oracle2, _, _, set_caller2, _ = load_bgp_env(netinfo_resp=nine_origins_ni)
    set_caller2("0x2222222222222222222222222222222222222222")
    cid9 = oracle2.register_check("1.1.1.0/24", 1001, 0)
    assert oracle2.verify_route_origin(cid9) == "ORACLE_UNAVAILABLE"
    assert oracle2.get_check(cid9)["reason"] == "live_origin_limit_exceeded_9_gt_8"


def test_malformed_and_out_of_range_asns_fail_safe_as_oracle_unavailable():
    """Regression: malformed (['bad']) or out-of-range ASN entries must NOT silently become UNANNOUNCED."""
    bad_asn_cases = [
        ('{"status":"ok","data":{"asns":["bad"],"prefix":"1.1.1.0/24"}}', "netinfo_malformed_asn_entry"),
        ('{"status":"ok","data":{"asns":["13335","bad"],"prefix":"1.1.1.0/24"}}', "netinfo_malformed_asn_entry"),
        ('{"status":"ok","data":{"asns":[null],"prefix":"1.1.1.0/24"}}', "netinfo_malformed_asn_entry"),
        ('{"status":"ok","data":{"asns":[true],"prefix":"1.1.1.0/24"}}', "netinfo_malformed_asn_entry"),
        ('{"status":"ok","data":{"asns":["0"],"prefix":"1.1.1.0/24"}}', "netinfo_asn_out_of_range"),
        ('{"status":"ok","data":{"asns":["4294967296"],"prefix":"1.1.1.0/24"}}', "netinfo_asn_out_of_range"),
        ('{"status":"ok","data":{"asns":[-5],"prefix":"1.1.1.0/24"}}', "netinfo_asn_out_of_range"),
    ]
    for body, expected_reason in bad_asn_cases:
        _, _, oracle, _, _, set_caller, _ = load_bgp_env(netinfo_resp=(200, body))
        set_caller("0x2222222222222222222222222222222222222222")
        cid = oracle.register_check("1.1.1.0/24", 13335, 0)
        assert oracle.verify_route_origin(cid) == "ORACLE_UNAVAILABLE"
        assert oracle.get_check(cid)["reason"] == expected_reason

    # Legitimate empty ASN list [] still cleanly classifies as UNANNOUNCED
    _, _, oracle_empty, _, _, set_caller_e, _ = load_bgp_env(
        netinfo_resp=(200, '{"status":"ok","data":{"asns":[],"prefix":"1.1.1.0/24"}}')
    )
    set_caller_e("0x2222222222222222222222222222222222222222")
    cid_e = oracle_empty.register_check("1.1.1.0/24", 13335, 0)
    assert oracle_empty.verify_route_origin(cid_e) == "UNANNOUNCED"


if __name__ == "__main__":
    passed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
            passed += 1
    print(f"\nAll {passed} BGPShield tests passed.")
