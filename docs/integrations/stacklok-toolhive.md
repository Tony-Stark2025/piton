# Using Piton with Stacklok ToolHive (Cedar Policies)

Stacklok ToolHive handles container isolation, MCP registry distribution, and Cedar authorization at runtime. What ToolHive doesn't tell you on its own is whether a candidate Cedar policy will accidentally block 15% of legitimate agent calls once you flip enforcement on — or whether a repo's `.claude/settings.json` has a `curl | sh` hook waiting to fire on laptop checkout.

Piton sits right above ToolHive. Use Piton to lint coding-agent configs in CI, pin MCP `tools/list` contracts with split SHA-256 hashes, replay shadow traces offline, and compile your calibrated `piton.yaml` bounds into clean Cedar policies.

## Where Piton fits in a ToolHive stack

1. **Pre-merge CI (`piton scan` + `piton lock`):** Catches `.claude/settings.json` hook RCE, `.vscode/tasks.json` `folderOpen` autorun, poisoned `.cursor/rules`, and third-party MCP `tools/list` rug pulls before anything reaches ToolHive.
2. **Offline policy calibration (`piton replay`):** Replays tokenized traces or OTel JSONL spans against your `piton.yaml` bounds and proves a 0% false-block rate before you touch production.
3. **Cedar compilation (`piton export --format cedar`):** Generates ready-to-load `.cedar` files with proper Cedar `Long` vs. `decimal("...")` typing and wildcard-escaped `like` predicates.

## Compiling `piton.yaml` to Cedar

Given a `piton.yaml` with bounded tool parameters:

```yaml
version: "1"
agent:
  id: support-ops
  mode: enforce
identity:
  mode: oidc_obo
  require_delegated_sub: true
mcp_servers:
  zendesk-mcp:
    url: https://mcp.internal.example.com/zendesk
    trust_tier: third_party
    tools:
      issue_credit:
        tier: bounded_write
        idempotency_key: required
        parameter_bounds:
          amount_cents:
            min: 100
            max: 5000
          recipient:
            allow_domains: ["acme.com"]
            deny_domains: ["evil.example"]
```

Verify zero false blocks against recorded traces (include `mcp.idempotency_key` on spans for tools with `idempotency_key: required`), then emit Cedar:

```bash
uvx piton-cli replay \
  --config piton.yaml \
  --traces .piton/traces.jsonl \
  --strict \
  --export cedar > toolhive-policies.cedar
```

Or compile directly:

```bash
uvx piton-cli export --config piton.yaml --format cedar --output toolhive-policies.cedar
```

## Notes on Cedar type semantics

Cedar is strict about numeric types and intentionally omits PCRE regex and string length functions so policy evaluation stays decidable:

- **Whole numbers vs. decimals:** Integer bounds (`min: 100`, `max: 5000`) compile to native Cedar `Long` comparisons (`context.arguments.amount_cents <= 5000`). Fractional bounds (`max: 49.99`) compile to Cedar `decimal("49.99")` extension calls (`lessThanOrEqual(decimal("49.99"))`).
- **Domain guards:** Both `allow_domains` and `deny_domains` compile to `like` clauses with URL-userinfo smuggling checks (`!(*://*)`, `!(*?*)`, `!(*/*)`) and escaped `*` wildcards.
- **`regex` and `max_length`:** Because Cedar's core language doesn't expose PCRE regex or `size()` on strings, Piton emits explicit `// NOTE:` comments in the `.cedar` output reminding operators to enforce those two bounds via JSON Schema or the Piton sidecar.

## Bonus: Lock down local laptops from the same `piton.yaml`

ToolHive governs containerized MCP servers, while engineers still run Claude Code and Cursor locally. From the exact same `piton.yaml` and `piton.lock`, export enterprise IDE allowlists:

```bash
piton export --config piton.yaml --lockfile piton.lock --format claude-managed-mcp -o managed-mcp.json
piton export --config piton.yaml --lockfile piton.lock --format cursor-allowlist -o cursor-allowlist.json
```

One git-reviewed policy file feeds CI SARIF annotations, laptop MDM allowlists, and ToolHive Cedar enforcement without drift.
