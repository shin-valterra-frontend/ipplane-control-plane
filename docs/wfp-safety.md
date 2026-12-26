# WFP safety notes (read before touching any filter)

## What IppLane installs today
All filters live in **one IppLane sublayer**, created through a **dynamic** WFP session, on the four ALE authorization layers (connect / accept, V4 / V6).

| Filters | Action | Weight | Present |
| --- | --- | --- | --- |
| Control bypass: the LAN and Tailscale ranges of `policy.toml` | PERMIT, soft | 15 | while the fleet is ON |
| Media bypass: the SRT/RTMP ports of `policy.toml` | PERMIT, soft | 14 | while the fleet is ON |
| Leak guard, LAN carve-out for the listed browsers | PERMIT, soft | 15 | while ON, if a listed browser is installed |
| Leak guard: UDP over IPv4 and everything over IPv6 of those browsers, loopback excepted | BLOCK | 4 | same |
| Lane lock: the proxy IP and port of one account that is failed over, quarantined or EXCLUDED | BLOCK | 4 | until that lane is released |

- **There is no global BLOCK.** A lane lock closes one IP:port. All other traffic, TCP over IPv4 of a browser without a proxy included, is not touched.
- **Every PERMIT is soft**: `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` is not set anywhere. A BLOCK of another product in its own sublayer still wins.
- Dynamic session = Windows deletes the sublayer and every filter in it when the session handle closes or the process dies. Nothing survives a crash, and nothing protects after one either: lane locks and the leak guard are gone until the engine is back.
- A dead-man lease removes everything if the control loop stops renewing it.
- The encrypted outer traffic of Tailscale (public addresses) is **not** covered by the bypass; only the addresses inside the tailnet are.
- Refused by the code: static sessions, a second `install` on one session, a sublayer owned by another session, a BLOCK without the bypass PERMITs or as heavy as they are, a wide BLOCK without named programs, and any BLOCK naming Tailscale, OBS/SRT or IppLane.

## How filters change
- Blocking or releasing any number of lanes is **one transaction** (`WfpEngine::replace`). Accounts that fail in the same round, retries of failed locks, EXCLUDED lanes at start and all releases at shutdown go together.
- Only the **difference** is written. A PERMIT that stays keeps its filter id and is never deleted and re-added. (Before this, one lane change rewrote all filters. That was already atomic, so there was no moment without PERMITs, but Windows had to process every filter again.)
- Any error, the commit included, **aborts**: the previous filters stay in force, none of the new ones appear.
- If a batch is refused, the fleet retries lane by lane, so one bad lane cannot leave the others open. Failed lanes are logged and retried on the next tick.
- If the installed filters are not the ones this session remembers (an external cleanup, for example), the whole set is rebuilt in one transaction.
- Not batched: separate commands typed or sent by the GUI, such as re-isolating accounts after an engine restart. Each is its own small transaction.

## How WFP arbitrates (why PERMIT is not a guarantee)
1. A connection is evaluated at a **layer** (here ALE connect / accept, V4 and V6).
2. Inside a layer, filters are grouped by **sublayer**. Sublayers are evaluated in order of their weight, **each one independently**.
3. Within a sublayer, the highest-weight matching filter decides: PERMIT or BLOCK.
4. A connection is allowed only if **no sublayer ends in a hard BLOCK**. A PERMIT in one sublayer does *not* override a BLOCK in another sublayer.
5. **Soft vs hard permit (verified 2026-12-22 against Microsoft Learn, "Filter Arbitration" and `FWPM_FILTER0`).** A PERMIT is **soft by default** and *can* be blocked at another sublayer. Setting `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` clears the action right and makes the permit **hard**: only a callout Veto can override it. Caveats: one sentence on the arbitration page reads the opposite way ("if this flag is cleared … hard") and contradicts the page's own table and the flag name; I follow the table and the name. The page also says both "evaluate all sublayers even if one blocked" and "Block … stops the evaluation"; treat that as unresolved and verify empirically before relying on it. IppLane sets no flags today (all PERMITs are soft), so third-party blockers in other sublayers still win.

Consequences:
- IppLane's PERMITs cannot cut connectivity (they only say "this sublayer has no objection").
- They also **cannot rescue** traffic that Windows Defender Firewall, another VPN, or endpoint software blocks in its own sublayer. "Bypass" means "IppLane will not block this", not "this will connect".
- Hence every IppLane BLOCK sits in the **IppLane sublayer** and relies on IppLane PERMITs (higher weight, same sublayer) to carve out Control and Media. Never put a BLOCK in a different sublayer than the PERMITs, or the PERMITs stop protecting Tailscale/LAN/media.

## Rules for every BLOCK (#8 lane lock, leak guard)
1. BLOCK filters live in the same dynamic session and the same sublayer as the PERMIT bypass rules, with strictly lower weight than every PERMIT (PERMIT weights are 15 control / 14 media; Account blocks use 4 and must stay ≤ 8).
2. Change PERMITs and BLOCKs in **one transaction**; abort on any error so a half-installed Kill Switch is impossible.
3. Never install BLOCK before the dynamic session is confirmed open.
4. `--wfp-cleanup --force` removes PERMITs of a live instance; it deletes the whole sublayer, BLOCKs and PERMITs together, in one transaction, so a BLOCK is never left without its PERMITs.
5. Real-traffic checks must pass in CI before any BLOCK ships. Windows drops blocked UDP silently (`send` still succeeds), so judge UDP by a missing answer; a blocked TCP connect fails with 10013.

## Emergency recovery
- Stop the IppLane process: dynamic session closes, all IppLane filters vanish.
- `ipplane-diag --wfp-cleanup --force` (elevated) deletes leftovers of a static session.
- `netsh wfp show filters` to inspect; a reboot also clears dynamic objects.
