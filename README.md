# BGPShield — Dual-Endpoint RIPEstat BGP Origin × RPKI ROA Route-Protection Pool for GenLayer

`BGPShield` is a **two-contract composable GenLayer Intelligent Contract primitive** (`RPKIOriginOracle` + `RouteProtectionPool`) that verifies live Internet BGP route announcements against cryptographic **RFC 6811 RPKI ROA** validations via RIPE NCC's public RIPEstat APIs under `gl.eq_principle.strict_eq`, and settles **multi-subscriber pro-rata native `GEN` SLA rebates** via a pull-payment ledger.

## Two-Contract Architecture

1. **`contracts/rpki_origin_oracle.py` (`RPKIOriginOracle`)**:
   - Registers an IPv4 CIDR prefix (`/8`..`/24`) and expected origin ASN (`BGP-0001`, ...) in either **live BGP mode** (`suspected_asn == 0`) or **explicit ROA audit mode** (`suspected_asn > 0`).
   - Independent validators query **both** `stat.ripe.net/data/network-info/data.json` (live announcing ASNs) and `stat.ripe.net/data/rpki-validation/data.json` (Routinator ROA state: `valid` / `invalid_asn` / `invalid_length` / `unknown`) under `gl.eq_principle.strict_eq`.
   - **Complete Live-Origin Validation & Strict Fail-Safe Parsing**:
     - Validates **every** returned live origin ASN up to `MAX_SUPPORTED_LIVE_ORIGINS = 8` without silent truncation (so an invalid 4th+ origin triggers `RPKI_INVALID_HIJACK` rather than being missed).
     - If live announcing origins exceed `MAX_SUPPORTED_LIVE_ORIGINS`, fails closed as `ORACLE_UNAVAILABLE` (`live_origin_limit_exceeded_...`) rather than silently truncating.
     - Rejects malformed (`["bad"]`, `[null]`, `[true]`) or out-of-range (`0`, `-5`, `> 4294967295`) ASN entries as `ORACLE_UNAVAILABLE` (`netinfo_malformed_asn_entry` / `netinfo_asn_out_of_range`) instead of silently dropping them into `UNANNOUNCED`.
     - HTTP errors, non-`"ok"` RIPEstat status, or malformed HTTP-200 payloads deterministically seal `ORACLE_UNAVAILABLE`.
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
| **RPKIOriginOracle** | `0x87c70037807aEeF6F88C43aa04ccF3c97A80744F` | [Studio Explorer](https://explorer-studio.genlayer.com/address/0x87c70037807aEeF6F88C43aa04ccF3c97A80744F) |
| **RouteProtectionPool** | `0xD12eE4Afc197203dB4D93fc4ED5725Fae7D1fb6D` | [Studio Explorer](https://explorer-studio.genlayer.com/address/0xD12eE4Afc197203dB4D93fc4ED5725Fae7D1fb6D) |

### Verified Live StudioNet Runs (14/14 `MAJORITY_AGREE`)
- **Contract Deployments**: Deployed `RPKIOriginOracle` (`0x07d40b36...`) and `RouteProtectionPool` (`0x6fe4c329...`).
- **Live BGP Valid Check (`BGP-0001`)**: `1.1.1.0/24` / `AS13335` verified `RPKI_VALID` live against RIPEstat (`0xd518419b...`).
- **ROA Conflict Audit (`BGP-0002`)**: `1.1.1.0/24` with unauthorized `AS15169` verified `RPKI_INVALID_AUDIT` (`0xa3b57828...`).
- **Active Subscribed Pool (`RPP-0001`, 1.0 GEN collateral + 0.1 GEN sub fee)**: Blocked rebate from `RPKI_VALID` (`0x4e65a89e...`, `ERROR`), blocked rebate from audit-mode check (`0xe0ba7cfd...`, `ERROR`), and blocked early expiry before `end_epoch` (`0xd283e0e0...`, `ERROR`).
- **Unsubscribed Pool Refund (`RPP-0002`, 0.5 GEN)**: Operator cancelled `CANCELLED_REFUNDED` (`0x83f5cced...`) and withdrew `0.5000 GEN` (`0x6e8cbeb6...`).
- **Final Invariant**: `invariant_balanced: true` (`1.6 GEN` deposited = `0.5 GEN` withdrawn + `1.1 GEN` active pool locked).

## Running Local Tests

```bash
python3 tests/test_bgp_shield.py
```

Covers all 7 test suites: invalid 4th sorted live origin detection (`RPKI_INVALID_HIJACK`) + `>8` origin limit fail-closed (`ORACLE_UNAVAILABLE`), malformed (`["bad"]`) & out-of-range ASN rejection (`ORACLE_UNAVAILABLE`, never `UNANNOUNCED`), exact zero-dust pro-rata hijack rebates, audit-mode rejection on live payouts, trusted chain-time clean expiry, unsubscribed pool cancellation, out-of-window proof rejection, and malformed/non-ok HTTP-200 RIPEstat failure cases.

## License
MIT
