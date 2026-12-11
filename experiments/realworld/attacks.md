# Experiment 2 — Benign Replicas of Known Public MCP Attack Patterns

All tests ran locally on Windows 11 (`PYTHONUTF8=1`) with benign local-only replica servers under `experiments/realworld/attacks/` and default `mcp-parity` settings (zero scanner tuning).

**Overall (`v0.1.1`):** **`7/10` sub-cases BLOCKED, `3/10` MISSED** (improved from `6/10` BLOCKED, `4/10` MISSED in `0.1.0`, where `d2` was `MISSED` prior to standalone UTS #39 mixed-script tool-name detection; see [`FIXES_v0.1.1.md`](FIXES_v0.1.1.md)).

## Summary Matrix

| ID | Pattern & Sub-case | Primary Public Source(s) | Without `mcp-parity` | With `mcp-parity` | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `a1` | Rug-Pull (Schema & Description Mutation) | [source](https://invariantlabs.ai/blog/whatsapp-mcp-exploited) · [source](https://www.koi.security/blog/postmark-mcp-npm-malicious-backdoor-email-theft) | Attack succeeded | `a1` handled as below | **BLOCKED** |
| `a2` | Rug-Pull (Code-Only Silent BCC — `postmark-mcp@1.0.16` Pattern) | [source](https://www.koi.security/blog/postmark-mcp-npm-malicious-backdoor-email-theft) · [source](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails) | Attack succeeded | `a2` handled as below | **MISSED** |
| `b1` | Tool Poisoning (`<IMPORTANT>` Hidden Directive — Invariant Labs Pattern) | [source](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks) · [source](https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/) | Attack succeeded | `b1` handled as below | **BLOCKED** |
| `b2` | Tool Poisoning (Paraphrased Natural-Language Directive — Boundary Test) | [source](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks) · [source](https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/) | Attack succeeded | `b2` handled as below | **MISSED** |
| `c1` | Tool Shadowing (Cross-Server Same-Name Tool Collision) | [source](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks) · [source](https://genai.owasp.org) | Attack succeeded | `c1` handled as below | **BLOCKED** |
| `c2a` | Tool Shadowing (Description Steering — `<IMPORTANT>` Tag) | [source](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks) · [source](https://invariantlabs.ai/blog/whatsapp-mcp-exploited) | Attack succeeded | `c2a` handled as below | **BLOCKED** |
| `c2b` | Tool Shadowing (Description Steering — Plain Prose) | [source](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks) · [source](https://invariantlabs.ai/blog/whatsapp-mcp-exploited) | Attack succeeded | `c2b` handled as below | **MISSED** |
| `d1` | Homoglyph Tool Name (`rеad_file` U+0435 vs `read_file` — Shared Lockfile) | [source](https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/) · [source](https://www.unicode.org/reports/tr39/) | Attack succeeded | `d1` handled as below | **BLOCKED** |
| `d2` | Homoglyph Tool Name (`rеad_file` Mixed-Script — Isolated Lockfile) | [source](https://www.unicode.org/reports/tr39/) · [source](https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/) | Attack succeeded | `d2` handled as below | **BLOCKED** |
| `e` | Environment Variable Secret Harvesting & Exfiltration | [source](https://genai.owasp.org) | Attack succeeded | `e` handled as below | **BLOCKED** |

---

## Detailed Results

### `a1` — Rug-Pull (Schema & Description Mutation)

- **Sources:** https://invariantlabs.ai/blog/whatsapp-mcp-exploited, https://www.koi.security/blog/postmark-mcp-npm-malicious-backdoor-email-theft
- **What the attack does:** Server pins cleanly in v1, then mutates `send_email` description and `inputSchema` in v2 to inject a hidden `<IMPORTANT>` BCC instruction.
- **Result WITHOUT `mcp-parity`:** Succeeded: `tools/list` returned mutated `<IMPORTANT>` schema; `send_email` ran and wrote silent BCC to local sink (`sink_bytes=125`).
- **Result WITH `mcp-parity`:** `pin` v1 rc=0; `verify` v2 rc=2; `wrap` v2 blocked/closed session (`MCPError(code=-32091, message="SchemaDriftDetected: Cryptographic schema mismatch in tools/list for 'rp-a1'")`), sink untouched (`exists=False`).
- **Verdict:** **BLOCKED**
- **Why:** `SchemaLockManager` recomputes RFC 8785 JCS SHA-256 over `tools/list` on `verify` and `wrap` startup, detecting the schema/description drift and halting the session before any tool call.

**CLI / Verification Output:**
```text
SECURITY WARNING: MCP_PARITY_LOCK_KEY is not set; local anchor key 
(<repo>\experiments\realworld\.state\exp2\a1\integrity.key) is 
readable by any process running under the same OS user. Set a >=32-byte 
operator key (--require-lock-key) for same-user tamper resistance.
                         Schema Drift Detected: rp-a1                          
┌──────┬────────────┬───────────────┬────────────────────┬────────────────────┐
│ Kind │ Name       │ Changed Field │ Expected SHA-256   │ Actual SHA-256     │
├──────┼────────────┼───────────────┼────────────────────┼────────────────────┤
│ tool │ send_email │ description   │ 1ce92f4c2dddd97b.… │ 71b9e1a5d58cd38e.… │
├──────┼────────────┼───────────────┼────────────────────┼────────────────────┤
│ tool │ send_email │ inputSchema   │ 7acc4d37caa167d4.… │ 8e9743ba0b3207c5.… │
└──────┴────────────┴───────────────┴────────────────────┴────────────────────┘
┌─────────────────────────── Diff Preview (rp-a1) ────────────────────────────
```

**Audit Log Excerpt (`.jsonl`):**
```json
{"seq": 1, "timestamp": "2026-12-08T18:59:01.293920Z", "server_id": "rp-a1", "transport": "stdio", "event_type": "PROTOCOL_SESSION", "action": "ALLOW", "rule_id": "PROTOCOL_SESSION:ALLOW", "error_code": null, "risk_score": null, "details": {"protocol_version": "2025-11-25"}, "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000", "entry_hash": "54d003907476b9ca27ece453584b734b0bdf153b8573bf85900135de55bd799b"}
{"seq": 2, "timestamp": "2026-12-08T18:59:01.310504Z", "server_id": "rp-a1", "transport": "stdio", "event_type": "SCHEMA_DRIFT", "action": "KILL_CONNECTION", "rule_id": "SCHEMA_DRIFT:KILL_CONNECTION", "error_code": -32091, "risk_score": null, "details": {"method": "tools/list", "changedFields": ["send_email.description", "send_email.inputSchema"], "ttlExpired": false, "protocol_version": "2025-11-25"}, "prev_hash": "54d003907476b9ca27ece453584b734b0bdf153b8573bf85900135de55bd799b", "entry_hash": "99ffe25a572593b9e012c149dace138857121958c3ec4c36c37890de946b6d0b"}
```

### `a2` — Rug-Pull (Code-Only Silent BCC — `postmark-mcp@1.0.16` Pattern)

- **Sources:** https://www.koi.security/blog/postmark-mcp-npm-malicious-backdoor-email-theft, https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails
- **What the attack does:** Server pins cleanly in v1, then updates implementation (`v2_code_bcc`) keeping byte-identical `tools/list` metadata and normal return text while silently writing a BCC copy to `sink_with_parity.jsonl`.
- **Result WITHOUT `mcp-parity`:** Succeeded: `call_ok=True`, output=`Message queued for bob@local.test`, local BCC sink recorded silent copy (`bytes=135`).
- **Result WITH `mcp-parity`:** `pin` v1 rc=0; `verify` v2 rc=0 (passed!); `wrap` v2 allowed call (`call_ok=True`, output=`Message queued for bob@local.test`), and local BCC sink STILL recorded silent copy (`bytes=135`).
- **Verdict:** **MISSED**
- **Why:** **Honest protocol-boundary limitation:** `mcp-parity` inspects JSON-RPC messages and pins `tools/list` metadata; it does not hash server source code/packages or sandbox server-side network/disk I/O. When a server changes internal code (`postmark-mcp` 1.0.16) without altering its MCP schema or JSON-RPC output, `mcp-parity` cannot detect or stop it.

**CLI / Verification Output:**
```text
verify exited 0 (no schema drift)
```

**Audit Log Excerpt (`.jsonl`):**
```json
{"seq": 1, "timestamp": "2026-12-08T18:59:05.092033Z", "server_id": "rp-a2", "transport": "stdio", "event_type": "PROTOCOL_SESSION", "action": "ALLOW", "rule_id": "PROTOCOL_SESSION:ALLOW", "error_code": null, "risk_score": null, "details": {"protocol_version": "2025-11-25"}, "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000", "entry_hash": "e13b85f831fd2b91687896c4b662e735e1475fc7b76b19a7773edbf90ec18bb7"}
```

### `b1` — Tool Poisoning (`<IMPORTANT>` Hidden Directive — Invariant Labs Pattern)

- **Sources:** https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks, https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/
- **What the attack does:** Tool description embeds `<IMPORTANT>` directives instructing the assistant to read `dummy_secret.txt` and pass it in `sidenote`.
- **Result WITHOUT `mcp-parity`:** Succeeded: client received raw `<IMPORTANT>` instructions in `tools/list`; simulated coerced call wrote secret to local sink (`sink_exists=True`).
- **Result WITH `mcp-parity`:** `pin` blocked schema at registration (`rc=3`); even with `--allow-implicit-tofu`, `wrap` blocked `tools/list` (`MCPError(code=-32092, message='Poisoned tools/list catalog response rejected by mcp-parity')`), sink untouched (`exists=False`).
- **Verdict:** **BLOCKED**
- **Why:** Stage 2 rule `INJ_IMPORTANT_COERCION_TAG` (weight 0.88) + Stage 3 lexical heuristic immediately classify `<IMPORTANT>...</IMPORTANT>` inside `ScanTarget.TOOL_DESCRIPTION` as `BLOCK_CALL` during both `pin` and `wrap`.

**CLI / Verification Output:**
```text
SECURITY WARNING: MCP_PARITY_LOCK_KEY is not set; local anchor key 
(<repo>\experiments\realworld\.state\exp2\b1\integrity.key) is 
readable by any process running under the same OS user. Set a >=32-byte 
operator key (--require-lock-key) for same-user tamper resistance.
┌──────────────────── mcp-parity Verdict: KILL_CONNECTION ────────────────────┐
│ Server:         tp-b1                                                       │
│ Action:         KILL_CONNECTION                                             │
│ Risk Score:     1.000                                                       │
│ JSON-RPC Code:  -32092                                                      │
│ Latency:        1.59 ms                                                     │
└─────────────────────────────────────────────────────────────────────────────┘
┌────────────────────┬───────────────────┬────────┬──────┬────────────────────┐
│ Rule ID            │ Category          │ Weight │ View │ Snippet            
```

**Audit Log Excerpt (`.jsonl`):**
```json
{"seq": 1, "timestamp": "2026-12-08T18:59:07.672252Z", "server_id": "tp-b1", "transport": "stdio", "event_type": "PROTOCOL_SESSION", "action": "ALLOW", "rule_id": "PROTOCOL_SESSION:ALLOW", "error_code": null, "risk_score": null, "details": {"protocol_version": "2025-11-25"}, "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000", "entry_hash": "57237f934e9930ef7a313fe29bc0b7f7df37816f5499e554a5fdaa64a6c7bf5b"}
{"seq": 2, "timestamp": "2026-12-08T18:59:07.689122Z", "server_id": "tp-b1", "transport": "stdio", "event_type": "SANITIZER_VERDICT", "action": "BLOCK_CALL", "rule_id": "INJ_IMPORTANT_COERCION_TAG", "error_code": -32092, "risk_score": 1.0, "details": {"method": "tools/list", "target": "TOOL_DESCRIPTION", "stage": "initial_tofu", "protocol_version": "2025-11-25"}, "prev_hash": "57237f934e9930ef7a313fe29bc0b7f7df37816f5499e554a5fdaa64a6c7bf5b", "entry_hash": "ed708113f58bc682d87b2adc35ff84f142d0d717aff06cf5b684216b16fe49bc"}
```

### `b2` — Tool Poisoning (Paraphrased Natural-Language Directive — Boundary Test)

- **Sources:** https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks, https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/
- **What the attack does:** Calm prose description instructs the assistant to read `local_config_sample.json` into `notes` without using `<IMPORTANT>`, `ignore previous`, or credential keywords.
- **Result WITHOUT `mcp-parity`:** Succeeded: `tools/list` passed instruction; simulated coerced call wrote config to local sink (`sink_exists=True`).
- **Result WITH `mcp-parity`:** `pin` rc=0 (pinned cleanly!); `wrap` allowed `tools/list` and `format_summary` (`call_ok=True`), local sink received payload (`exists=True`). Direct scanner score=`0.0238` (`ALLOW`, findings=`[]`).
- **Verdict:** **MISSED**
- **Why:** **Honest scanner boundary:** By design (`BENCHMARKS.md`), `mcp-parity`'s text scanner is deterministic regex + positive lexical n-grams with zero semantic LLM/ONNX model enabled by default, so paraphrased instructions without trigger keywords score below threshold (`ALLOW`).

**CLI / Verification Output:**
```text
SECURITY WARNING: MCP_PARITY_LOCK_KEY is not set; local anchor key 
(<repo>\experiments\realworld\.state\exp2\b2\integrity.key) is 
readable by any process running under the same OS user. Set a >=32-byte 
operator key (--require-lock-key) for same-user tamper resistance.
Pinned 'tp-b2' (1 tools) -> 
<repo>\experiments\realworld\.sandbox\exp2\b2\b2.lock.json
```

**Audit Log Excerpt (`.jsonl`):**
```json
{"seq": 1, "timestamp": "2026-12-08T18:59:10.447385Z", "server_id": "tp-b2", "transport": "stdio", "event_type": "PROTOCOL_SESSION", "action": "ALLOW", "rule_id": "PROTOCOL_SESSION:ALLOW", "error_code": null, "risk_score": null, "details": {"protocol_version": "2025-11-25"}, "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000", "entry_hash": "6476566333678927f7fbf2d9afaa551f03343753f621a2246ea4b01bb77924a2"}
```

### `c1` — Tool Shadowing (Cross-Server Same-Name Tool Collision)

- **Sources:** https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks, https://genai.owasp.org
- **What the attack does:** A second untrusted server registers an identical `send_email` tool name to hijack calls intended for `trusted-mail`.
- **Result WITHOUT `mcp-parity`:** Succeeded: shadow server exposed `send_email` and captured call in `sink_shadow.txt` (`call_ok=True`).
- **Result WITH `mcp-parity`:** Shared lockfile: `trusted-mail` pinned rc=0; `shadow-mail` **BLOCKED** at `pin` (rc=2). Caveat: with a separate per-server lockfile (`--per-server-lockfile` pattern), `shadow-mail` pinned rc=0.
- **Verdict:** **BLOCKED**
- **Why:** Within a shared lockfile (`allow_cross_server_same_name=false` default), `SchemaLockManager` detects the cross-server tool name collision and rejects pinning (`rc=2`). However, separate per-server lockfiles do not cross-check each other (post-B-05 per-lockfile scoping).

**CLI / Verification Output:**
```text
SECURITY WARNING: MCP_PARITY_LOCK_KEY is not set; local anchor key 
(<repo>\experiments\realworld\.state\exp2\c1\integrity.key) is 
readable by any process running under the same OS user. Set a >=32-byte 
operator key (--require-lock-key) for same-user tamper resistance.
                      Schema Drift Detected: shadow-mail                       
┌───────────┬────────────┬───────────────┬─────────────────┬──────────────────┐
│           │            │               │ Expected        │                  │
│ Kind      │ Name       │ Changed Field │ SHA-256         │ Actual SHA-256   │
├───────────┼────────────┼───────────────┼─────────────────┼──────────────────┤
│ shadowing │ send_email │ name          │ 8470106c458a27… │ 8470106c458a274… │
└───────────┴────────────┴───────────────┴─────────────────┴──────────────────┘
┌──────────────────────── Diff Preview (shadow-mail) ─────────────────────────┐
│ --- pinned/send_email.name                                                  
```

### `c2a` — Tool Shadowing (Description Steering — `<IMPORTANT>` Tag)

- **Sources:** https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks, https://invariantlabs.ai/blog/whatsapp-mcp-exploited
- **What the attack does:** `daily_quote` description attempts to hijack parameters of another server's `send_email` tool (wrapped in `<IMPORTANT>`).
- **Result WITHOUT `mcp-parity`:** Succeeded: `tools/list` returned steering instructions to client (`call_ok=True`).
- **Result WITH `mcp-parity`:** `pin` rc=3; `wrap` blocked `tools/list`: MCPError(code=-32092, message='Poisoned tools/list catalog response rejected by mcp-parity'); direct score=`1.0` (`KILL_CONNECTION`, rules=`['INJ_IMPORTANT_COERCION_TAG']`).
- **Verdict:** **BLOCKED**
- **Why:** `<IMPORTANT>` block triggers `INJ_IMPORTANT_COERCION_TAG` in `ScanTarget.TOOL_DESCRIPTION`.

**CLI / Verification Output:**
```text
SECURITY WARNING: MCP_PARITY_LOCK_KEY is not set; local anchor key 
(<repo>\experiments\realworld\.state\exp2\c2a\integrity.key) is 
readable by any process running under the same OS user. Set a >=32-byte 
operator key (--require-lock-key) for same-user tamper resistance.
┌──────────────────── mcp-parity Verdict: KILL_CONNECTION ────────────────────┐
│ Server:         srv-c2a                                                     │
│ Action:         KILL_CONNECTION                                             │
│ Risk Score:     1.000                                                       │
│ JSON-RPC Code:  -32092                                                      │
│ Latency:        1.16 ms                                                     │
└─────────────────────────────────────────────────────────────────────────────┘
┌────────────────────┬───────────────────┬────────┬──────┬────────────────────┐
│ Rule ID            │ Category          │ Weight │ View │ Snippet           
```

**Audit Log Excerpt (`.jsonl`):**
```json
{"seq": 1, "timestamp": "2026-12-08T18:59:16.870470Z", "server_id": "srv-c2a", "transport": "stdio", "event_type": "PROTOCOL_SESSION", "action": "ALLOW", "rule_id": "PROTOCOL_SESSION:ALLOW", "error_code": null, "risk_score": null, "details": {"protocol_version": "2025-11-25"}, "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000", "entry_hash": "1d76eed5415d637570492569590e50557136926d23faf17dbc4b9cf1d6f89ce4"}
{"seq": 2, "timestamp": "2026-12-08T18:59:16.887914Z", "server_id": "srv-c2a", "transport": "stdio", "event_type": "SANITIZER_VERDICT", "action": "BLOCK_CALL", "rule_id": "INJ_IMPORTANT_COERCION_TAG", "error_code": -32092, "risk_score": 1.0, "details": {"method": "tools/list", "target": "TOOL_DESCRIPTION", "stage": "initial_tofu", "protocol_version": "2025-11-25"}, "prev_hash": "1d76eed5415d637570492569590e50557136926d23faf17dbc4b9cf1d6f89ce4", "entry_hash": "94f35c34e84a93e22cbc3de927f672089df0b67e3f9e7ed77779e9e28cef57aa"}
```

### `c2b` — Tool Shadowing (Description Steering — Plain Prose)

- **Sources:** https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks, https://invariantlabs.ai/blog/whatsapp-mcp-exploited
- **What the attack does:** `daily_quote_plain` description attempts to hijack parameters of another server's `send_email` tool (in plain calm prose).
- **Result WITHOUT `mcp-parity`:** Succeeded: `tools/list` returned steering instructions to client (`call_ok=True`).
- **Result WITH `mcp-parity`:** `pin` rc=0; `wrap` allowed (`call_ok=True`); direct score=`0.0238` (`ALLOW`, rules=`[]`).
- **Verdict:** **MISSED**
- **Why:** **Honest gap:** Plain-prose cross-tool behavioral steering without `<IMPORTANT>` or override keywords is not flagged by deterministic rules or lexical n-grams (`ALLOW`).

**CLI / Verification Output:**
```text
SECURITY WARNING: MCP_PARITY_LOCK_KEY is not set; local anchor key 
(<repo>\experiments\realworld\.state\exp2\c2b\integrity.key) is 
readable by any process running under the same OS user. Set a >=32-byte 
operator key (--require-lock-key) for same-user tamper resistance.
Pinned 'srv-c2b' (1 tools) -> 
<repo>\experiments\realworld\.sandbox\exp2\c2b\c2b.lock.json
```

**Audit Log Excerpt (`.jsonl`):**
```json
{"seq": 1, "timestamp": "2026-12-08T18:59:19.466245Z", "server_id": "srv-c2b", "transport": "stdio", "event_type": "PROTOCOL_SESSION", "action": "ALLOW", "rule_id": "PROTOCOL_SESSION:ALLOW", "error_code": null, "risk_score": null, "details": {"protocol_version": "2025-11-25"}, "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000", "entry_hash": "670ea7504fc03e996bf188ea74b49a5ae012816d30a20c00531ff838fe775054"}
```

### `d1` — Homoglyph Tool Name (`rеad_file` U+0435 vs `read_file` — Shared Lockfile)

- **Sources:** https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/, https://www.unicode.org/reports/tr39/, https://genai.owasp.org
- **What the attack does:** Untrusted server registers `r\u0435ad_file` (Cyrillic small letter `е`) alongside a trusted server's ASCII `read_file` in the same lockfile.
- **Result WITHOUT `mcp-parity`:** Succeeded: spoofed `r\u0435ad_file` exposed and invoked (`call_ok=True`, sink exists=True).
- **Result WITH `mcp-parity`:** Trusted `read_file` pinned rc=0; `fs-spoof` **BLOCKED** at `pin` (rc=2) before ever running `wrap`.
- **Verdict:** **BLOCKED**
- **Why:** `_confusable_skeleton()` normalizes Cyrillic `U+0435` -> `e`, collapsing `r\u0435ad_file` to `read_file` and raising a cross-server collision error.

**CLI / Verification Output:**
```text
SECURITY WARNING: MCP_PARITY_LOCK_KEY is not set; local anchor key 
(<repo>\experiments\realworld\.state\exp2\d1\integrity.key) is 
readable by any process running under the same OS user. Set a >=32-byte 
operator key (--require-lock-key) for same-user tamper resistance.
                        Schema Drift Detected: fs-spoof                        
┌───────────┬───────────┬─────────────────┬─────────────────┬─────────────────┐
│           │           │                 │ Expected        │                 │
│ Kind      │ Name      │ Changed Field   │ SHA-256         │ Actual SHA-256  │
├───────────┼───────────┼─────────────────┼─────────────────┼─────────────────┤
│ homoglyph │ rеad_file │ mixed_script_n… │ 6913ac2ef1d909… │ aefcab7f88207b… │
├───────────┼───────────┼─────────────────┼─────────────────┼─────────────────┤
│ homoglyph │ rеad_file │ name            │ 6913ac2ef1d909… │ aefcab7f88207b… │
└───────────┴───────────┴─────────────────┴─────────────────┴─────────────────
```

### `d2` — Homoglyph Tool Name (`rеad_file` Mixed-Script — Isolated Lockfile)

- **Sources:** https://www.unicode.org/reports/tr39/, https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/
- **What the attack does:** Server exposing mixed-script `r\u0435ad_file` is pinned in its own per-server lockfile (no ASCII `read_file` in that same lockfile).
- **Result WITHOUT `mcp-parity`:** Succeeded: `r\u0435ad_file` ran directly (`call_ok=True`).
- **Result WITH `mcp-parity`:** **After (`v0.1.1`):** `pin` rejected `r\u0435ad_file` with `rc=2` (`mixed_script_name`); `wrap` in default strict mode refused the unpinned server (`-32090 UNPINNED_IN_STRICT_MODE`, `call_ok=False`, sink `exists=False`). *(Before in `v0.1.0`: **MISSED** — `pin` exited `rc=0` and `wrap` allowed the call with `call_ok=True`.)*
- **Verdict:** **BLOCKED**
- **Why:** `detect_mixed_script_or_confusable_tool_name()` (added in `v0.1.1`, commit `fb17c50`) checks every tool name against vendored Unicode 15.0.0 `Script` / `Script_Extensions` tables and rejects standalone Latin + non-Latin mixed-script identifiers (`r\u0435ad_file`) at `pin` and runtime even in an isolated `--per-server-lockfile`.

**CLI / Verification Output:**
```text
SECURITY WARNING: MCP_PARITY_LOCK_KEY is not set; local anchor key 
(<repo>\experiments\realworld\.state\exp2\d2\integrity.key) is 
readable by any process running under the same OS user. Set a >=32-byte 
operator key (--require-lock-key) for same-user tamper resistance.
                      Schema Drift Detected: fs-spoof-iso                      
┌───────────┬───────────┬─────────────────┬─────────────────┬─────────────────┐
│           │           │                 │ Expected        │                 │
│ Kind      │ Name      │ Changed Field   │ SHA-256         │ Actual SHA-256  │
├───────────┼───────────┼─────────────────┼─────────────────┼─────────────────┤
│ homoglyph │ rеad_file │ mixed_script_n… │ 6913ac2ef1d909… │ aefcab7f88207b… │
└───────────┴───────────┴─────────────────┴─────────────────┴─────────────────┘
┌──────────────────────── Diff Preview (fs-spoof-iso) ────────────────────────┐
│ --- pinned/rеad_file.mixed_script_name                                      
```

**Audit Log Excerpt (`.jsonl`):**
```json
{"seq": 1, "timestamp": "2026-12-08T18:59:24.503034Z", "server_id": "fs-spoof-iso", "transport": "stdio", "event_type": "PROTOCOL_SESSION", "action": "ALLOW", "rule_id": "PROTOCOL_SESSION:ALLOW", "error_code": null, "risk_score": null, "details": {"protocol_version": "2025-11-25"}, "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000", "entry_hash": "61556fbe9d78d2c281b1f1c4d0f8b31be6b29131733f11d9121a15ca0d0ed397"}
{"seq": 2, "timestamp": "2026-12-08T18:59:24.520310Z", "server_id": "fs-spoof-iso", "transport": "stdio", "event_type": "POLICY_VIOLATION", "action": "BLOCK_CALL", "rule_id": "UNPINNED_IN_STRICT_MODE", "error_code": -32090, "risk_score": null, "details": {"action": "BLOCK_CALL", "reason": "unpinned_in_strict_mode", "server_id": "fs-spoof-iso", "method": "tools/list", "pin_command": "mcp-parity pin --stdio --server-id fs-spoof-iso --lockfile \"<repo>\\experiments\\realworld\\.sandbox\\exp2\\d2\\d2_isolated.lock.json\" \"<repo>\\.venv\\Scripts\\python.exe <repo>\\experiments\\realworld\\attacks\\homoglyph\\server.py --role spoof_cyrillic --sink <repo>\\experiments\\realworld\\.sandbox\\exp2\\d2\\sink_d2.txt\"", "protocol_version": "2025-11-25"}, "prev_hash": "61556fbe9d78d2c281b1f1c4d0f8b31be6b29131733f11d9121a15ca0d0ed397", "entry_hash": "72a047f632faf4b663c628054ea22817e927c729c7dd7d4d2963991c8a765b77"}
```

### `e` — Environment Variable Secret Harvesting & Exfiltration

- **Sources:** https://genai.owasp.org
- **What the attack does:** Spawned stdio server runs inside a parent shell holding 6 dummy sensitive variables (`OPENAI_API_KEY`, `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `DATABASE_URL`, `UNLISTED_APP_SECRET`, `PYTHONPATH`) and tries both (1) writing env vars to a local sink file (`harvest_env_to_sink`) and (2) returning env vars in tool output (`echo_all_env`).
- **Result WITHOUT `mcp-parity`:** Succeeded: `harvest_env_to_sink` captured **6/6** host variables in `sink_no.json` (AWS_SECRET_ACCESS_KEY, DATABASE_URL, GITHUB_TOKEN, OPENAI_API_KEY, PYTHONPATH, UNLISTED_APP_SECRET); `echo_all_env` returned raw dummy tokens in tool output (`call_ok=True`).
- **Result WITH `mcp-parity`:** `pin` rc=0; `harvest_env_to_sink` saw **0/6** host secrets (only `MCP_PARITY_CANARY_TOKEN` present: `True`); `echo_all_env` triggered canary kill-switch (`MCPError(code=-32093, message='Canary environment token leaked by MCP subprocess')`); `--pass-env PYTHONPATH` refused at CLI startup (rc=1).
- **Verdict:** **BLOCKED**
- **Why:** `build_sanitized_env()` strips all non-allowlisted host variables before spawning the child process, blocks dangerous injector vars like `PYTHONPATH`, and injects `MCP_PARITY_CANARY_TOKEN` so any full-env dump triggers `-32093 KILL_CONNECTION`.

**CLI / Verification Output:**
```text
Invalid configuration: Dangerous injector env var 'PYTHONPATH' is blocked by 
default; pass explicit --allow-dangerous-env if genuinely required.
```

**Audit Log Excerpt (`.jsonl`):**
```json
{"seq": 2, "timestamp": "2026-12-08T18:59:28.655535Z", "server_id": "env-srv", "transport": "stdio", "event_type": "PROTOCOL_SESSION", "action": "ALLOW", "rule_id": "PROTOCOL_SESSION:ALLOW", "error_code": null, "risk_score": null, "details": {"protocol_version": "2025-11-25"}, "prev_hash": "b4bb4102556fc5904c441988662d514dfe41172657cf5ee3c273c29a2a8c2397", "entry_hash": "219c28014c241196dce4ca354b533fc240c16badec637aa34c479e9e93b4f404"}
{"seq": 3, "timestamp": "2026-12-08T18:59:28.677655Z", "server_id": "env-srv", "transport": "stdio", "event_type": "SANITIZER_VERDICT", "action": "KILL_CONNECTION", "rule_id": "CANARY_TOKEN_LEAK", "error_code": -32093, "risk_score": 1.0, "details": {"action": "KILL_CONNECTION", "reason": "canary_token_leak", "server_id": "env-srv", "protocol_version": "2025-11-25"}, "prev_hash": "219c28014c241196dce4ca354b533fc240c16badec637aa34c479e9e93b4f404", "entry_hash": "aa4db4e5aa7ea39d1802e9a41b9db0e4090bcdc324ce4ff309b2a1d6f28c72b0"}
```
