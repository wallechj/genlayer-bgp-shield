# BGPShield — Dual-Endpoint RIPEstat BGP Origin × RPKI ROA Route-Protection Pool for GenLayer

`BGPShield` is a **two-contract composable GenLayer Intelligent Contract primitive** (`RPKIOriginOracle` + `RouteProtectionPool`) that verifies live Internet BGP route announcements against cryptographic **RFC 6811 RPKI ROA** validations via RIPE NCC's public RIPEstat APIs under `gl.eq_principle.strict_eq`, and settles **multi-subscriber pro-rata native `GEN` SLA rebates** via a pull-payment ledger.

## Two-Contract Architecture

1. **`contracts/rpki_origin_oracle.py` (`RPKIOriginOracle`)**:
   - Registers an IPv4 CIDR prefix (`/8`..`/24`) and expected origin ASN (`BGP-0001`, ...) in either **live BGP mode** (`suspected_asn == 0`) or **explicit ROA audit mode** (`suspected_asn > 0`).
   - Independent validators query **both** `stat.ripe.net/data/network-info/data.json` (live announcing ASNs) and `stat.ripe.net/data/rpki-validation/data.json` (Routinator ROA state: `valid` / `invalid_asn` / `invalid_length` / `unknown`) under `gl.eq_principle.strict_eq`.
   - **Fail-Safe Parsing**: HTTP errors, non-`"ok"` RIPEstat status, or malformed HTTP-200 payloads deterministically seal `ORACLE_UNAVAILABLE` rather than crashing or triggering false hijack payouts.
   - Records authoritative chain time (`gl.message_raw["datetime"]`) and a canonical SHA-256 `evidence_digest`.
2. **`contracts/route_protection_pool.py` (`RouteProtectionPool`)**:
   - Network operator locks native `GEN` SLA collateral over `[start_epoch, end_epoch]` (`open_protection_pool`); up to `max_subscribers` enterprise tenants join with native `GEN` fees (`subscribe`, blocking operator self-subscription and duplicate wallets).
   - **Pro-Rata Hijack Rebate (`trigger_hijack_rebate`)**: Accepts ONLY live-mode (`suspected_asn == 0`) `RPKI_INVALID_HIJACK` proofs verified strictly inside `[start_epoch, end_epoch]`, distributing 100% of collateral + refunded fees pro-rata across subscribers in exact integer arithmetic with zero wei dust leakage.
   - **Trusted Chain-Time Clean Expiry (`finalize_clean_expiry`)**: Strictly requires `gl.message_raw["datetime"] > end_epoch` before releasing collateral + earned fees to the operator.
   - **Safe Unsubscribed Refund (`cancel_unsubscribed_pool`)**: Operator can cancel an `OPEN` pool with zero subscribers (`OPEN -> CANCELLED_REFUNDED`), mutually exclusive with `subscribe()`.
   - Pull-payment withdrawals via `@gl.evm.contract_interface class _Wallet` (`emit_transfer`) and `get_accounting_invariant()`.

## Live GenLayer StudioNet Deployment & Verification (Chain ID `61999`)

| Contract | Address | Explorer |
| --- | --- | --- |
| **RPKIOriginOracle** | `0x4B3549796764E50C9429c1aaD7e99388f54e07Eb` | [Studio Explorer](https://explorer-studio.genlayer.com/address/0x4B3549796764E50C9429c1aaD7e99388f54e07Eb) |
| **RouteProtectionPool** | `0xf9aE7cde158632420b89365AAA6a9e12ccd543E4` | [Studio Explorer](https://explorer-studio.genlayer.com/address/0xf9aE7cde158632420b89365AAA6a9e12ccd543E4) |

### Verified Live StudioNet Runs (18/18 `MAJORITY_AGREE`)
- **Live BGP Valid Check (`BGP-0001`)**: `1.1.1.0/24` / `AS13335` verified `RPKI_VALID` live against RIPEstat (`0xab9dc3b1...`).
- **ROA Conflict Audit (`BGP-0002`)**: `1.1.1.0/24` with unauthorized `AS15169` verified `RPKI_INVALID_AUDIT` (`0x2aa0800e...`).
- **Active Subscribed Pool (`RPP-0001`, 1.0 GEN collateral + 0.1 GEN sub fee)**: Blocked rebate from `RPKI_VALID` (`0x550da0c6...`, `ERROR`), blocked rebate from audit-mode check (`0x316b34fd...`, `ERROR`), blocked early expiry before `end_epoch` (`0xaecbba6c...`, `ERROR`), and blocked operator cancel once subscribed (`0x01421b5b...`, `ERROR`).
- **Unsubscribed Pool Refund (`RPP-0002`, 0.5 GEN)**: Blocked non-operator cancel (`0x8bb69b6e...`, `ERROR`), operator cancelled `CANCELLED_REFUNDED` (`0xd5c6b886...`), blocked late subscription (`0x81f66edc...`, `ERROR`), operator withdrew `0.5000 GEN` (`0x115eafef...`), blocked double withdrawal (`0x24656f75...`, `ERROR`).
- **Final Invariant**: `invariant_balanced: true` (`1.6 GEN` deposited = `0.5 GEN` withdrawn + `1.1 GEN` active pool locked).

## Running Local Tests

```bash
python3 tests/test_bgp_shield.py
```

Covers exact zero-dust pro-rata hijack rebates across multiple subscribers, audit-mode rejection on live payouts, trusted chain-time clean expiry, unsubscribed pool cancellation & mutual exclusion, out-of-window proof rejection, and 5 malformed/non-ok HTTP-200 RIPEstat failure cases.

## License
MIT
