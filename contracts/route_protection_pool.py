# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }

from genlayer import *
from datetime import datetime, timezone
import hashlib
import json
import re
import typing


@gl.evm.contract_interface
class _Wallet:
    class View:
        pass

    class Write:
        pass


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
        raise ValueError(f"IPv4 CIDR out of range: {prefix}")
    return f"{octets[0]}.{octets[1]}.{octets[2]}.{octets[3]}/{plen}"


def compute_pro_rata_rebates(subscribers: list, total_pool_wei: int) -> list:
    """
    Deterministic integer pro-rata distribution across subscribers weighted by fee_wei.
    Any integer division remainder dust is deterministically assigned to the subscriber with
    the largest fee_wei (tie-broken by earliest index) so exact wei conservation holds.
    """
    total_weight = sum(int(s["fee_wei"]) for s in subscribers)
    if total_weight <= 0 or total_pool_wei <= 0:
        raise ValueError("Invalid pro-rata inputs")
    payouts = []
    allocated = 0
    best_idx = 0
    best_weight = -1
    for i, s in enumerate(subscribers):
        w = int(s["fee_wei"])
        share = (total_pool_wei * w) // total_weight
        payouts.append(share)
        allocated += share
        if w > best_weight:
            best_weight = w
            best_idx = i
    remainder = total_pool_wei - allocated
    if remainder > 0:
        payouts[best_idx] += remainder
    return payouts


class RouteProtectionPool(gl.Contract):
    """
    Multi-Subscriber Pro-Rata BGP/RPKI SLA Rebate Pool on GenLayer.

    - A network operator locks native GEN collateral protecting a specific IPv4 CIDR prefix and
      authorized ASN over a UTC coverage window [start_epoch, end_epoch].
    - Up to max_subscribers enterprise tenants subscribe with native GEN fees (>= min_sub_fee_wei)
      before end_epoch.
    - If RPKIOriginOracle seals a live-mode (suspected_asn == 0) RPKI_INVALID_HIJACK proof whose
      verified_at_epoch falls inside [start_epoch, end_epoch], trigger_hijack_rebate() distributes
      100% of operator collateral + refunded subscriber fees pro-rata across all subscribers.
    - If end_epoch passes (strictly verified via trusted chain time gl.message_raw['datetime'])
      with no hijack triggered, finalize_clean_expiry() releases collateral + earned fees to the operator.
    - If a pool has zero subscribers, the operator can safely call cancel_unsubscribed_pool() at any
      time (including before or after end_epoch) so collateral is never locked.
    - Strict pull-payment ledger via _Wallet.emit_transfer with auditable wei conservation invariant.
    """

    owner: Address
    oracle: Address
    pool_counter: u256
    total_deposited_wei: u256
    total_withdrawn_wei: u256
    total_locked_wei: u256
    total_withdrawable_wei: u256
    pools: TreeMap[str, str]
    pool_ids: DynArray[str]
    withdrawable: TreeMap[Address, u256]

    def __init__(self, oracle_address: str):
        self.owner = gl.message.sender_address
        self.oracle = Address(oracle_address)
        self.pool_counter = u256(0)
        self.total_deposited_wei = u256(0)
        self.total_withdrawn_wei = u256(0)
        self.total_locked_wei = u256(0)
        self.total_withdrawable_wei = u256(0)

    def _read_check(self, check_id: str) -> dict:
        raw = gl.get_contract_at(self.oracle).view().get_check_json(check_id)
        if not raw:
            raise ValueError(f"RPKIOriginOracle check not found: {check_id}")
        return json.loads(raw)

    def _chain_epoch(self) -> int:
        return parse_chain_datetime_epoch(gl.message_raw["datetime"])

    def _credit(self, recipient: Address, amount_wei: int) -> None:
        if amount_wei <= 0:
            return
        prev = int(self.withdrawable.get(recipient, u256(0)))
        self.withdrawable[recipient] = u256(prev + amount_wei)
        self.total_withdrawable_wei = u256(int(self.total_withdrawable_wei) + amount_wei)

    @gl.public.write.payable
    def open_protection_pool(
        self,
        prefix: str,
        authorized_asn: int,
        start_epoch: int,
        end_epoch: int,
        max_subscribers: int,
        min_sub_fee_wei: int,
    ) -> str:
        clean_prefix = normalize_ipv4_prefix(prefix)
        if isinstance(authorized_asn, bool) or not isinstance(authorized_asn, int) or not (1 <= authorized_asn <= 4_294_967_295):
            raise ValueError("Invalid authorized_asn")
        if end_epoch <= start_epoch:
            raise ValueError("end_epoch must be strictly greater than start_epoch")
        now_epoch = self._chain_epoch()
        if end_epoch <= now_epoch:
            raise ValueError("end_epoch must be in the future relative to trusted chain time")
        if max_subscribers < 1 or max_subscribers > 50:
            raise ValueError("max_subscribers must be 1..50")
        if min_sub_fee_wei <= 0:
            raise ValueError("min_sub_fee_wei must be strictly positive")

        collateral_wei = int(gl.message.value)
        if collateral_wei <= 0:
            raise ValueError("Operator must attach strictly positive GEN SLA collateral")

        self.pool_counter = u256(int(self.pool_counter) + 1)
        pid = f"RPP-{int(self.pool_counter):04d}"

        pool = {
            "pool_id": pid,
            "operator": str(gl.message.sender_address),
            "prefix": clean_prefix,
            "authorized_asn": authorized_asn,
            "start_epoch": int(start_epoch),
            "end_epoch": int(end_epoch),
            "max_subscribers": int(max_subscribers),
            "min_sub_fee_wei": int(min_sub_fee_wei),
            "collateral_wei": collateral_wei,
            "total_fees_wei": 0,
            "subscribers": [],
            "status": "OPEN",
            "trigger_check_id": "",
            "settlement_digest": "",
        }
        self.pools[pid] = canonical_json(pool)
        self.pool_ids.append(pid)

        self.total_deposited_wei = u256(int(self.total_deposited_wei) + collateral_wei)
        self.total_locked_wei = u256(int(self.total_locked_wei) + collateral_wei)
        return pid

    @gl.public.write.payable
    def subscribe(self, pool_id: str) -> int:
        """Enterprise tenant joins an OPEN protection pool before end_epoch with native GEN fee."""
        raw = self.pools.get(pool_id, "")
        if not raw:
            raise ValueError(f"Pool not found: {pool_id}")
        pool = json.loads(raw)
        if pool["status"] != "OPEN":
            raise ValueError(f"Pool {pool_id} is not OPEN ({pool['status']})")

        now_epoch = self._chain_epoch()
        if now_epoch >= int(pool["end_epoch"]):
            raise ValueError(f"Subscription window closed at {pool['end_epoch']} (chain_epoch={now_epoch})")

        caller = str(gl.message.sender_address)
        if caller.lower() == pool["operator"].lower():
            raise ValueError("Operator cannot subscribe to own protection pool")

        subs = pool["subscribers"]
        if len(subs) >= int(pool["max_subscribers"]):
            raise ValueError("Pool has reached max_subscribers")
        if any(s["account"].lower() == caller.lower() for s in subs):
            raise ValueError("Account already subscribed to this pool")

        fee_wei = int(gl.message.value)
        if fee_wei < int(pool["min_sub_fee_wei"]):
            raise ValueError(f"Subscription fee {fee_wei} wei below minimum {pool['min_sub_fee_wei']}")

        subs.append({"account": caller, "fee_wei": fee_wei})
        pool["total_fees_wei"] = int(pool["total_fees_wei"]) + fee_wei
        self.pools[pool_id] = canonical_json(pool)

        self.total_deposited_wei = u256(int(self.total_deposited_wei) + fee_wei)
        self.total_locked_wei = u256(int(self.total_locked_wei) + fee_wei)
        return len(subs)

    @gl.public.write
    def cancel_unsubscribed_pool(self, pool_id: str) -> str:
        """Operator-only safe refund for an OPEN pool that has zero subscribers."""
        raw = self.pools.get(pool_id, "")
        if not raw:
            raise ValueError(f"Pool not found: {pool_id}")
        pool = json.loads(raw)
        if pool["status"] != "OPEN":
            raise ValueError(f"Pool {pool_id} is not OPEN ({pool['status']})")
        caller = str(gl.message.sender_address)
        if caller.lower() != pool["operator"].lower():
            raise ValueError("Only the operator can cancel an unsubscribed pool")
        if len(pool["subscribers"]) > 0:
            raise ValueError("Cannot cancel pool once subscribers have joined")

        collateral = int(pool["collateral_wei"])
        pool["status"] = "CANCELLED_REFUNDED"
        pool["settlement_digest"] = sha256_hex(canonical_json(pool))
        self.pools[pool_id] = canonical_json(pool)

        self.total_locked_wei = u256(int(self.total_locked_wei) - collateral)
        self._credit(Address(pool["operator"]), collateral)
        return "CANCELLED_REFUNDED"

    @gl.public.write
    def trigger_hijack_rebate(self, pool_id: str, check_id: str) -> str:
        """
        Distribute operator collateral + refunded fees pro-rata to subscribers using a sealed
        live-mode RPKI_INVALID_HIJACK proof verified within [start_epoch, end_epoch].
        """
        raw = self.pools.get(pool_id, "")
        if not raw:
            raise ValueError(f"Pool not found: {pool_id}")
        pool = json.loads(raw)
        if pool["status"] != "OPEN":
            raise ValueError(f"Pool {pool_id} is not OPEN ({pool['status']})")
        subs = pool["subscribers"]
        if not subs:
            raise ValueError("Pool has no subscribers to rebate")

        chk = self._read_check(check_id)
        if not chk.get("live_mode", False):
            raise ValueError("Only live-mode BGP checks (suspected_asn == 0) can trigger SLA rebates")
        if chk.get("status") != "RPKI_INVALID_HIJACK":
            raise ValueError(f"Check {check_id} is not RPKI_INVALID_HIJACK ({chk.get('status')})")
        if chk.get("prefix") != pool["prefix"] or int(chk.get("expected_asn", 0)) != int(pool["authorized_asn"]):
            raise ValueError("Check prefix/ASN does not match protection pool")

        v_epoch = int(chk.get("verified_at_epoch", 0))
        if not (int(pool["start_epoch"]) <= v_epoch <= int(pool["end_epoch"])):
            raise ValueError(
                f"Check verified_at_epoch ({v_epoch}) outside pool window [{pool['start_epoch']}, {pool['end_epoch']}]"
            )

        total_dist = int(pool["collateral_wei"]) + int(pool["total_fees_wei"])
        payouts = compute_pro_rata_rebates(subs, total_dist)

        for i, sub in enumerate(subs):
            sub["payout_wei"] = payouts[i]
            self._credit(Address(sub["account"]), payouts[i])

        pool["status"] = "HIJACK_REBATED"
        pool["trigger_check_id"] = check_id
        pool["oracle_digest"] = chk.get("evidence_digest", "")
        pool["settlement_digest"] = sha256_hex(canonical_json(pool))
        self.pools[pool_id] = canonical_json(pool)

        self.total_locked_wei = u256(int(self.total_locked_wei) - total_dist)
        return "HIJACK_REBATED"

    @gl.public.write
    def finalize_clean_expiry(self, pool_id: str) -> str:
        """
        Strictly after end_epoch in trusted chain time, settle an un-triggered pool cleanly
        and credit collateral + earned subscription fees to the operator.
        """
        raw = self.pools.get(pool_id, "")
        if not raw:
            raise ValueError(f"Pool not found: {pool_id}")
        pool = json.loads(raw)
        if pool["status"] != "OPEN":
            raise ValueError(f"Pool {pool_id} is not OPEN ({pool['status']})")

        now_epoch = self._chain_epoch()
        if now_epoch <= int(pool["end_epoch"]):
            raise ValueError(
                f"Cannot finalize clean expiry before end_epoch ({pool['end_epoch']}) passes (chain_epoch={now_epoch})"
            )

        total_out = int(pool["collateral_wei"]) + int(pool["total_fees_wei"])
        pool["status"] = "EXPIRED_CLEAN"
        pool["operator_payout_wei"] = total_out
        pool["settlement_digest"] = sha256_hex(canonical_json(pool))
        self.pools[pool_id] = canonical_json(pool)

        self.total_locked_wei = u256(int(self.total_locked_wei) - total_out)
        self._credit(Address(pool["operator"]), total_out)
        return "EXPIRED_CLEAN"

    @gl.public.write
    def withdraw(self) -> int:
        caller = gl.message.sender_address
        amount_wei = int(self.withdrawable.get(caller, u256(0)))
        if amount_wei <= 0:
            raise ValueError("No withdrawable balance")
        self.withdrawable[caller] = u256(0)
        self.total_withdrawable_wei = u256(int(self.total_withdrawable_wei) - amount_wei)
        self.total_withdrawn_wei = u256(int(self.total_withdrawn_wei) + amount_wei)
        _Wallet(caller).emit_transfer(value=u256(amount_wei))
        return amount_wei

    @gl.public.view
    def get_pool(self, pool_id: str) -> typing.Any:
        raw = self.pools.get(pool_id, "")
        return json.loads(raw) if raw else {}

    @gl.public.view
    def list_pools(self) -> typing.Any:
        out = []
        for pid in self.pool_ids:
            raw = self.pools.get(pid, "")
            if raw:
                out.append(json.loads(raw))
        return out

    @gl.public.view
    def get_withdrawable(self, account: str) -> int:
        return int(self.withdrawable.get(Address(account), u256(0)))

    @gl.public.view
    def get_accounting_invariant(self) -> typing.Any:
        deposited = int(self.total_deposited_wei)
        withdrawn = int(self.total_withdrawn_wei)
        locked = int(self.total_locked_wei)
        pending = int(self.total_withdrawable_wei)
        return {
            "oracle": str(self.oracle),
            "pool_count": int(self.pool_counter),
            "total_deposited_wei": deposited,
            "total_withdrawn_wei": withdrawn,
            "total_locked_wei": locked,
            "total_withdrawable_wei": pending,
            "invariant_balanced": (deposited - withdrawn) == (locked + pending),
        }
