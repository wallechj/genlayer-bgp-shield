# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }

from genlayer import *
from datetime import datetime, timezone
import hashlib
import json
import re
import typing

RIPESTAT_NETINFO_BASE = "https://stat.ripe.net/data/network-info/data.json"
RIPESTAT_RPKI_BASE = "https://stat.ripe.net/data/rpki-validation/data.json"
VALID_RPKI_STATES = ("valid", "invalid_asn", "invalid_length", "unknown")
MAX_SUPPORTED_LIVE_ORIGINS = 8


def canonical_json(data: typing.Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_chain_datetime_epoch(raw_dt: str) -> int:
    s = str(raw_dt or "").strip()
    if not s:
        raise ValueError("Missing trusted chain timestamp in gl.message_raw['datetime']")
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return int(dt.timestamp())


def normalize_ipv4_prefix(prefix: str) -> str:
    cleaned = prefix.strip()
    m = re.match(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})$", cleaned)
    if not m:
        raise ValueError(f"Invalid IPv4 CIDR prefix: {prefix}")
    octets = [int(m.group(i)) for i in range(1, 5)]
    plen = int(m.group(5))
    if any(o < 0 or o > 255 for o in octets) or not (8 <= plen <= 24):
        raise ValueError(f"IPv4 CIDR out of range (octets 0..255, /8../24): {prefix}")
    return f"{octets[0]}.{octets[1]}.{octets[2]}.{octets[3]}/{plen}"


def validate_asn(asn: int, allow_zero: bool = False) -> int:
    if isinstance(asn, bool) or not isinstance(asn, int):
        raise ValueError("ASN must be an integer")
    if allow_zero and asn == 0:
        return 0
    if not (1 <= asn <= 4_294_967_295):
        raise ValueError(f"ASN out of range (1..4294967295): {asn}")
    return asn


def parse_ripestat_network_info(raw_json: str) -> dict:
    """
    Parse RIPEstat network-info payload safely; returns ok=False on malformed/non-ok payloads
    or any malformed/out-of-range ASN entry (never silently drops bad entries into UNANNOUNCED).
    """
    try:
        payload = json.loads(raw_json)
    except Exception:
        return {"ok": False, "error": "netinfo_malformed_json", "asns": [], "prefix": ""}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "netinfo_unexpected_type", "asns": [], "prefix": ""}
    if payload.get("status") != "ok":
        return {"ok": False, "error": f"netinfo_status_{payload.get('status', 'missing')}", "asns": [], "prefix": ""}
    data = payload.get("data")
    if not isinstance(data, dict):
        return {"ok": False, "error": "netinfo_missing_data", "asns": [], "prefix": ""}
    raw_asns = data.get("asns")
    if not isinstance(raw_asns, list):
        return {"ok": False, "error": "netinfo_invalid_asns", "asns": [], "prefix": ""}

    asns = []
    for item in raw_asns:
        if isinstance(item, bool):
            return {"ok": False, "error": "netinfo_malformed_asn_entry", "asns": [], "prefix": ""}
        if isinstance(item, int):
            val = item
        elif isinstance(item, str):
            s = item.strip().upper()
            if s.startswith("AS"):
                s = s[2:]
            if not re.match(r"^\d+$", s):
                return {"ok": False, "error": "netinfo_malformed_asn_entry", "asns": [], "prefix": ""}
            val = int(s)
        else:
            return {"ok": False, "error": "netinfo_malformed_asn_entry", "asns": [], "prefix": ""}

        if not (1 <= val <= 4_294_967_295):
            return {"ok": False, "error": "netinfo_asn_out_of_range", "asns": [], "prefix": ""}
        if val not in asns:
            asns.append(val)

    asns.sort()
    return {
        "ok": True,
        "error": "",
        "asns": asns,
        "prefix": str(data.get("prefix", "")).strip(),
    }


def parse_ripestat_rpki_validation(raw_json: str) -> dict:
    """Parse RIPEstat rpki-validation payload safely; returns ok=False on malformed or non-ok status."""
    try:
        payload = json.loads(raw_json)
    except Exception:
        return {"ok": False, "error": "rpki_malformed_json", "rpki_status": "", "roa_count": 0}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "rpki_unexpected_type", "rpki_status": "", "roa_count": 0}
    if payload.get("status") != "ok":
        return {"ok": False, "error": f"rpki_status_{payload.get('status', 'missing')}", "rpki_status": "", "roa_count": 0}
    data = payload.get("data")
    if not isinstance(data, dict):
        return {"ok": False, "error": "rpki_missing_data", "rpki_status": "", "roa_count": 0}
    rpki_status = str(data.get("status", "")).strip().lower()
    if rpki_status not in VALID_RPKI_STATES:
        return {"ok": False, "error": f"rpki_unexpected_state_{rpki_status}", "rpki_status": "", "roa_count": 0}
    roas = data.get("validating_roas")
    if roas is not None and not isinstance(roas, list):
        return {"ok": False, "error": "rpki_invalid_roas_field", "rpki_status": "", "roa_count": 0}
    return {
        "ok": True,
        "error": "",
        "rpki_status": rpki_status,
        "roa_count": len(roas) if isinstance(roas, list) else 0,
    }


def classify_bgp_rpki_verdict(
    expected_asn: int,
    live_asns: list,
    rpki_results: dict,
    suspected_asn: int = 0,
) -> dict:
    """
    Deterministic RFC 6811 BGP origin x RPKI ROA classification:
    - Live BGP mode (suspected_asn == 0): inspects ALL live announcing ASNs from RIPEstat
      network-info and their corresponding RPKI ROA validation states.
      * Any live origin ASN missing a valid RPKI result -> ORACLE_UNAVAILABLE (fail closed).
      * Any live origin ASN with 'invalid_asn' or 'invalid_length' -> RPKI_INVALID_HIJACK.
      * No live announcing ASN -> UNANNOUNCED.
      * Any live ASN 'unknown' (no covering ROA) -> NO_ROA_COVERAGE.
      * All live ASNs 'valid' and expected_asn announcing -> RPKI_VALID.
      * All live ASNs 'valid' under ROA but expected_asn not among them -> ORIGIN_MISMATCH.
    - Explicit ROA audit mode (suspected_asn > 0): checks whether suspected_asn is RPKI-invalid
      against the prefix's published ROAs (never used for automatic live-hijack pool payouts).
    """
    if suspected_asn > 0:
        st = rpki_results.get(str(suspected_asn), "")
        if st not in VALID_RPKI_STATES:
            return {"status": "ORACLE_UNAVAILABLE", "reason": f"missing_rpki_result_as{suspected_asn}"}
        if st in ("invalid_asn", "invalid_length"):
            return {"status": "RPKI_INVALID_AUDIT", "reason": f"as{suspected_asn}_{st}"}
        if st == "valid":
            return {"status": "RPKI_VALID_AUDIT", "reason": f"as{suspected_asn}_valid"}
        return {"status": "NO_ROA_COVERAGE", "reason": f"as{suspected_asn}_{st}"}

    if not live_asns:
        return {"status": "UNANNOUNCED", "reason": "no_active_bgp_origin_asn"}

    for asn in live_asns:
        st = rpki_results.get(str(asn), "")
        if st not in VALID_RPKI_STATES:
            return {"status": "ORACLE_UNAVAILABLE", "reason": f"missing_rpki_result_as{asn}"}

    for asn in live_asns:
        st = rpki_results[str(asn)]
        if st in ("invalid_asn", "invalid_length"):
            return {"status": "RPKI_INVALID_HIJACK", "reason": f"live_origin_as{asn}_{st}"}

    for asn in live_asns:
        st = rpki_results[str(asn)]
        if st == "unknown":
            return {"status": "NO_ROA_COVERAGE", "reason": f"live_origin_as{asn}_no_roa"}

    if expected_asn in live_asns:
        return {"status": "RPKI_VALID", "reason": f"expected_as{expected_asn}_rpki_valid"}
    return {"status": "ORIGIN_MISMATCH", "reason": f"expected_as{expected_asn}_not_in_live_{live_asns[0]}"}


class RPKIOriginOracle(gl.Contract):
    """
    Dual-Endpoint RIPEstat BGP Origin x RFC 6811 RPKI ROA Oracle Primitive for GenLayer.

    - Independent validators query RIPEstat network-info (live announcing ASNs) and RIPEstat
      rpki-validation (Routinator ROA verification) under gl.eq_principle.strict_eq.
    - Strict live-origin handling: validates EVERY returned live origin ASN (up to
      MAX_SUPPORTED_LIVE_ORIGINS = 8) without truncation, fails closed with ORACLE_UNAVAILABLE
      if the supported origin limit is exceeded, and rejects any malformed or out-of-range ASN
      entry as ORACLE_UNAVAILABLE instead of silently dropping it into UNANNOUNCED.
    - Records authoritative chain timestamp (gl.message_raw['datetime']) and canonical SHA-256
      evidence digest for synchronous consumption by RouteProtectionPool.
    """

    owner: Address
    check_counter: u256
    checks: TreeMap[str, str]
    check_ids: DynArray[str]

    def __init__(self):
        self.owner = gl.message.sender_address
        self.check_counter = u256(0)

    @gl.public.write
    def register_check(self, prefix: str, expected_asn: int, suspected_asn: int = 0) -> str:
        clean_prefix = normalize_ipv4_prefix(prefix)
        clean_expected = validate_asn(expected_asn, allow_zero=False)
        clean_suspected = validate_asn(suspected_asn, allow_zero=True)
        now_epoch = parse_chain_datetime_epoch(gl.message_raw["datetime"])

        self.check_counter = u256(int(self.check_counter) + 1)
        cid = f"BGP-{int(self.check_counter):04d}"

        rec = {
            "check_id": cid,
            "creator": str(gl.message.sender_address),
            "prefix": clean_prefix,
            "expected_asn": clean_expected,
            "suspected_asn": clean_suspected,
            "live_mode": clean_suspected == 0,
            "created_at_epoch": now_epoch,
            "verified_at_epoch": 0,
            "status": "PENDING",
            "reason": "",
            "live_asns": [],
            "rpki_results": {},
            "roa_count": 0,
            "evidence_digest": "",
        }
        self.checks[cid] = canonical_json(rec)
        self.check_ids.append(cid)
        return cid

    @gl.public.write
    def verify_route_origin(self, check_id: str) -> str:
        """Query live RIPEstat network-info and rpki-validation under strict_eq and seal verdict."""
        raw = self.checks.get(check_id, "")
        if not raw:
            raise ValueError(f"Check not found: {check_id}")
        rec = json.loads(raw)
        if rec["status"] != "PENDING":
            raise ValueError(f"Check {check_id} already sealed ({rec['status']})")

        prefix = rec["prefix"]
        expected_asn = int(rec["expected_asn"])
        suspected_asn = int(rec["suspected_asn"])
        netinfo_url = f"{RIPESTAT_NETINFO_BASE}?resource={prefix}"

        def fetch_and_verify() -> str:
            try:
                ni_resp = gl.nondet.web.get(netinfo_url)
                ni_st = getattr(ni_resp, "status", getattr(ni_resp, "status_code", 0))
                if ni_st != 200:
                    return canonical_json({
                        "status": "ORACLE_UNAVAILABLE",
                        "reason": f"netinfo_http_{ni_st}",
                        "live_asns": [],
                        "rpki_results": {},
                        "roa_count": 0,
                    })
                ni_body = ni_resp.body.decode("utf-8", errors="replace") if isinstance(ni_resp.body, (bytes, bytearray)) else str(ni_resp.body)
                ni = parse_ripestat_network_info(ni_body)
                if not ni["ok"]:
                    return canonical_json({
                        "status": "ORACLE_UNAVAILABLE",
                        "reason": ni["error"],
                        "live_asns": [],
                        "rpki_results": {},
                        "roa_count": 0,
                    })

                live_asns = ni["asns"]
                if suspected_asn == 0 and len(live_asns) > MAX_SUPPORTED_LIVE_ORIGINS:
                    return canonical_json({
                        "status": "ORACLE_UNAVAILABLE",
                        "reason": f"live_origin_limit_exceeded_{len(live_asns)}_gt_{MAX_SUPPORTED_LIVE_ORIGINS}",
                        "live_asns": live_asns,
                        "rpki_results": {},
                        "roa_count": 0,
                    })

                target_asns = [suspected_asn] if suspected_asn > 0 else live_asns
                rpki_results = {}
                max_roas = 0

                for asn in target_asns:
                    rpki_url = f"{RIPESTAT_RPKI_BASE}?resource={asn}&prefix={prefix}"
                    r_resp = gl.nondet.web.get(rpki_url)
                    r_st = getattr(r_resp, "status", getattr(r_resp, "status_code", 0))
                    if r_st != 200:
                        return canonical_json({
                            "status": "ORACLE_UNAVAILABLE",
                            "reason": f"rpki_http_{r_st}",
                            "live_asns": live_asns,
                            "rpki_results": {},
                            "roa_count": 0,
                        })
                    r_body = r_resp.body.decode("utf-8", errors="replace") if isinstance(r_resp.body, (bytes, bytearray)) else str(r_resp.body)
                    rp = parse_ripestat_rpki_validation(r_body)
                    if not rp["ok"]:
                        return canonical_json({
                            "status": "ORACLE_UNAVAILABLE",
                            "reason": rp["error"],
                            "live_asns": live_asns,
                            "rpki_results": {},
                            "roa_count": 0,
                        })
                    rpki_results[str(asn)] = rp["rpki_status"]
                    if rp["roa_count"] > max_roas:
                        max_roas = rp["roa_count"]

                verdict = classify_bgp_rpki_verdict(expected_asn, live_asns, rpki_results, suspected_asn)
                return canonical_json({
                    "status": verdict["status"],
                    "reason": verdict["reason"],
                    "live_asns": live_asns,
                    "rpki_results": rpki_results,
                    "roa_count": max_roas,
                })
            except Exception as exc:
                return canonical_json({
                    "status": "ORACLE_UNAVAILABLE",
                    "reason": f"oracle_error:{type(exc).__name__}",
                    "live_asns": [],
                    "rpki_results": {},
                    "roa_count": 0,
                })

        agreed = json.loads(gl.eq_principle.strict_eq(fetch_and_verify))
        now_epoch = parse_chain_datetime_epoch(gl.message_raw["datetime"])
        rec.update(agreed)
        rec["verified_by"] = str(gl.message.sender_address)
        rec["verified_at_epoch"] = now_epoch
        rec["evidence_digest"] = sha256_hex(canonical_json(rec))
        self.checks[check_id] = canonical_json(rec)
        return rec["status"]

    @gl.public.view
    def get_check_json(self, check_id: str) -> str:
        return self.checks.get(check_id, "")

    @gl.public.view
    def get_check(self, check_id: str) -> typing.Any:
        raw = self.checks.get(check_id, "")
        return json.loads(raw) if raw else {}

    @gl.public.view
    def list_checks(self) -> typing.Any:
        out = []
        for cid in self.check_ids:
            raw = self.checks.get(cid, "")
            if raw:
                out.append(json.loads(raw))
        return out
