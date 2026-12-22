# WFP safety notes (read before touching #8 Kill Switch)

## What IppLane installs today
- Only **PERMIT** filters, in one IppLane sublayer, created through a **dynamic** WFP session.
- Dynamic session = Windows deletes the sublayer and every filter in it when the session handle closes or the process dies. Nothing survives a crash; nothing needs cleanup after a normal exit.
- `WfpEngine::install` refuses: static sessions, a second call on one session, and a sublayer already owned by another session.

## How WFP arbitrates (why PERMIT is not a guarantee)
1. A connection is evaluated at a **layer** (here ALE connect / accept, V4 and V6).
2. Inside a layer, filters are grouped by **sublayer**. Sublayers are evaluated in order of their weight, **each one independently**.
3. Within a sublayer, the highest-weight matching filter decides: PERMIT or BLOCK.
4. A connection is allowed only if **no sublayer ends in a hard BLOCK**. A PERMIT in one sublayer does *not* override a BLOCK in another sublayer.
5. **Soft vs hard permit (verified 2026-12-22 against Microsoft Learn, "Filter Arbitration" and `FWPM_FILTER0`).** A PERMIT is **soft by default** and *can* be blocked at another sublayer. Setting `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` clears the action right and makes the permit **hard**: only a callout Veto can override it. Caveats: one sentence on the arbitration page reads the opposite way ("if this flag is cleared … hard") and contradicts the page's own table and the flag name; I follow the table and the name. The page also says both "evaluate all sublayers even if one blocked" and "Block … stops the evaluation"; treat that as unresolved and verify empirically before relying on it. IppLane sets no flags today (all PERMITs are soft), so third-party blockers in other sublayers still win.

Consequences:
- IppLane's PERMITs cannot cut connectivity (they only say "this sublayer has no objection").
- They also **cannot rescue** traffic that Windows Defender Firewall, another VPN, or endpoint software blocks in its own sublayer. "Bypass" means "IppLane will not block this", not "this will connect".
- Hence #8 Kill Switch must put its BLOCK filters in the **IppLane sublayer** and rely on IppLane PERMITs (higher weight, same sublayer) to carve out Control and Media. Never put a Kill Switch BLOCK in a different sublayer than the PERMITs, or the PERMITs stop protecting Tailscale/LAN/media.

## Rules for #8
1. BLOCK filters live in the same dynamic session and the same sublayer as the PERMIT bypass rules, with strictly lower weight than every PERMIT (PERMIT weights are 15 control / 14 media; Account blocks must use ≤ 8).
2. Install PERMITs and BLOCKs in **one transaction**, PERMITs first; abort on any error so a half-installed Kill Switch is impossible.
3. Never install BLOCK before the dynamic session is confirmed open.
4. `--wfp-cleanup --force` removes PERMITs of a live instance; once BLOCKs exist this can cut Tailscale/LAN, so cleanup must remove BLOCKs and PERMITs together (it already deletes the whole sublayer in one transaction).
5. Real-traffic checks (loopback) must pass in CI before any BLOCK ships.

## Emergency recovery
- Stop the IppLane process: dynamic session closes, all IppLane filters vanish.
- `ipplane-diag --wfp-cleanup --force` (elevated) deletes leftovers of a static session.
- `netsh wfp show filters` to inspect; a reboot also clears dynamic objects.
