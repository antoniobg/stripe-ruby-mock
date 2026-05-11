# Security Review — antoniobg/stripe-ruby-mock

**Date:** 2026-05-11  
**Branch:** `cursor/codebase-security-review-d7e5`  
**Reviewer:** Automated Security Agent

## Summary

| Severity | Count |
|----------|-------|
| HIGH     | 1     |
| MEDIUM   | 0     |
| TOTAL    | 1     |

---

## Finding 1 — HIGH: Unauthenticated JSON-RPC Server with Arbitrary Method Invocation via `send()`

### Location

`lib/stripe_mock/server.rb:8-40`, `bin/stripe-mock-server:9-11`

### Description

The `StripeMock::Server` class starts a Jimson JSON-RPC server that binds to **all network interfaces** (`0.0.0.0`) on port 4999 by default with **no authentication or access control**. The server exposes a `get_data(key)` method that passes the client-supplied `key` parameter directly to Ruby's `Object#send()`, enabling any remote client to invoke arbitrary methods — including private methods inherited from `Kernel` — on the `StripeMock::Instance` object.

A secondary exposure exists in `destroy_resource(type, id)`, which similarly uses `@instance.send(type)` with attacker-controlled input.

### Impact

An attacker on the same network (or any network if the port is exposed) can:

- **Denial of Service:** Call `exit!` or `abort` to immediately terminate the server process, disrupting all dependent test runs and CI/CD pipelines.
- **Information Disclosure:** Call `methods`, `instance_variables`, or `class` to enumerate internal server state and available methods.
- **State Corruption:** Call `freeze` to make the instance object immutable, causing all subsequent mutation operations to raise `FrozenError`.
- **Data Manipulation:** Call any no-argument method on the instance, or use `destroy_resource` to delete arbitrary data.

### Verified

**Yes** — confirmed through code tracing:

1. `bin/stripe-mock-server` passes `host: '0.0.0.0'` default to `Server.start_new`
2. `Server.start_new` creates a `Jimson::Server` with the `Server` instance as handler, exposing all public methods via JSON-RPC
3. No authentication, API key, or access control exists anywhere in the server code
4. `get_data(key)` at line 34 calls `@instance.send(key)` where `key` is entirely client-controlled
5. `StripeMock::Instance` inherits from `Object`, which includes `Kernel` — making `exit!`, `abort`, `freeze`, `methods`, `instance_variables` all callable

### Attack Path

1. Attacker discovers a host running `stripe-mock-server` (port 4999 open, bound to `0.0.0.0`)
2. Attacker sends a JSON-RPC request:
   ```bash
   curl -X POST http://target:4999/ \
     -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","method":"get_data","params":["exit!"],"id":1}'
   ```
3. The server executes `@instance.send("exit!")` which calls `Kernel#exit!`
4. The server process terminates immediately — all in-flight test runs fail
5. For reconnaissance, the attacker can first call `get_data` with `"methods"` to list all available targets

### Evidence

- `lib/stripe_mock/server.rb:11` — `host => opts[:host] || '0.0.0.0'`
- `lib/stripe_mock/server.rb:34-36` — `def get_data(key); @instance.send(key); end`
- `lib/stripe_mock/server.rb:38-40` — `def destroy_resource(type, id); @instance.send(type).delete(id); end`
- `bin/stripe-mock-server:10` — `opt :host, ..., :default => '0.0.0.0'`
- No authentication middleware, token validation, or access control anywhere in the codebase

### Remediation

1. **Whitelist allowed keys** in `get_data` and `destroy_resource` instead of using `send()`:
   ```ruby
   ALLOWED_DATA_KEYS = %w[bank_tokens charges coupons customers events invoices invoice_items plans recipients subscriptions].freeze

   def get_data(key)
     raise "Invalid key: #{key}" unless ALLOWED_DATA_KEYS.include?(key.to_s)
     @instance.public_send(key)
   end
   ```

2. **Bind to localhost by default** (`127.0.0.1`) instead of `0.0.0.0`:
   ```ruby
   :host => opts[:host] || '127.0.0.1'
   ```

3. **Add optional shared-secret authentication** for JSON-RPC requests if the server must be network-accessible.

---

## Findings JSON

```json
{
  "findings": [
    {
      "severity": "high",
      "location": "lib/stripe_mock/server.rb:8-40",
      "description": "The StripeMock JSON-RPC server binds to `0.0.0.0:4999` with no authentication. The `get_data(key)` method passes the client-supplied `key` directly to Ruby's `Object#send()`, allowing any remote client to invoke arbitrary methods on the server instance — including `Kernel#exit!` for DoS, `Kernel#methods` for reconnaissance, and `Object#freeze` for state corruption. A secondary `send()` call exists in `destroy_resource(type, id)`.",
      "impact": "An attacker on the same network can terminate the server process (DoS), enumerate internal methods and state (info disclosure), corrupt server state, or manipulate test data — all without any credentials.",
      "verified": true,
      "attack_path": "1. Attacker discovers stripe-mock-server on port 4999 (bound to 0.0.0.0)\n2. Sends JSON-RPC: `{\"method\":\"get_data\",\"params\":[\"exit!\"]}`\n3. Server calls `@instance.send(\"exit!\")` → `Kernel#exit!`\n4. Process terminates, disrupting all dependent CI/CD test runs\n5. For recon: `get_data` with `\"methods\"` lists all invocable targets",
      "evidence": [
        "lib/stripe_mock/server.rb:11",
        "lib/stripe_mock/server.rb:34-36",
        "lib/stripe_mock/server.rb:38-40",
        "bin/stripe-mock-server:10"
      ],
      "remediation": "1. Whitelist allowed keys in `get_data` and `destroy_resource` instead of passing to `send()`. 2. Bind to `127.0.0.1` by default instead of `0.0.0.0`. 3. Add optional shared-secret authentication for network-accessible deployments.",
      "poc_video_notes": "PoC video not feasible — the vulnerability is in a Ruby JSON-RPC server that would need to be started and connected to over the network. The attack is trivially reproducible with a single curl command against a running instance."
    }
  ]
}
```
