# Using Piton with Solo.io `agentgateway`

`agentgateway` is great at routing MCP traffic and enforcing CEL expressions at the wire. Where teams get stuck isn't the proxy itself — it's authoring CEL rules by hand without breaking production agents, and knowing when an upstream third-party MCP server quietly rewrites its tool description overnight.

Piton sits above `agentgateway` as the lockfile and policy compiler. You don't replace your gateway. Instead, you pin your MCP manifests in git, replay recorded OpenTelemetry spans offline to prove zero false blocks, and compile calibrated CEL directly into your `agentgateway` config.

## Why pair them

- **Manifest integrity before traffic hits the gateway:** `piton lock --diff` catches silent `inputSchema` mutations (`structural_sha256`) and third-party docstring rug pulls (`description_sha256`) in PRs before you ever roll out a change.
- **No hand-rolled CEL guessing:** Writing `matches(...)` and domain-suffix guards by hand is slow, and one bad predicate breaks a live workflow. `piton replay` ingests your existing `agentgateway` OpenTelemetry JSONL spans, masks PII deterministically (`alice@acme.com` -> `tok_8f1a@acme.com`), and flags every call a candidate `piton.yaml` would block.

## Step 1: Pin your MCP servers and declare bounds

Run `piton init` inside the repo that owns your agent config:

```bash
uvx piton-cli init --repo . --probe
```

That writes `piton.yaml` (human-reviewed intent) and `piton.lock` (split SHA-256 pins). Add parameter bounds to sensitive tools in `piton.yaml`:

```yaml
version: "1"
agent:
  id: billing-agent
  mode: shadow
identity:
  mode: oidc_obo
  require_delegated_sub: true
mcp_servers:
  stripe-mcp:
    url: https://mcp.internal.example.com/stripe
    trust_tier: third_party
    tools:
      refund_invoice:
        tier: bounded_write
        idempotency_key: required
        parameter_bounds:
          amount:
            min: 1
            max: 250
          customer_email:
            allow_domains: ["acme.com"]
            deny_domains: ["mailinator.com"]
            max_length: 120
```

## Step 2: Replay OTel spans offline before compiling CEL

Export a sample of `agentgateway` MCP traces as JSONL (`mcp.server`, `mcp.tool`, `mcp.arguments`, `enduser.id`) and run counterfactual replay:

```bash
piton replay --config piton.yaml --traces ./agentgateway-spans.jsonl --strict
```

If replay reports `Blocked / Escalated: 0 (0.0%)`, compile straight to CEL:

```bash
piton replay \
  --config piton.yaml \
  --traces ./agentgateway-spans.jsonl \
  --strict \
  --export cel > agentgateway-cel-policies.yaml
```

You can also export directly without replay during CI checks:

```bash
piton export --config piton.yaml --format cel --output agentgateway-cel-policies.yaml
```

## Generated CEL output

Piton compiles every bound — numeric ceilings, enums, `allow_domains` (with URL userinfo `@` smuggling guards), `deny_domains`, `regex` (`matches(...)`), and `max_length` (`size(...) <= N`) — into double-quoted YAML CEL rules ready for `agentgateway`:

```yaml
policies:
  - name: allow_stripe_mcp_refund_invoice
    match: "mcp.server == \"stripe-mcp\" && mcp.tool.name == \"refund_invoice\" && has(jwt.sub) && jwt.sub != \"\" && ..."
```

## Gate PRs in CI

Keep your `piton.lock` and compiled CEL in sync on every pull request:

```yaml
- name: Piton MCP Lockfile & Agent Supply-Chain Gate
  uses: Tony-Stark2025/piton@v0.5.0
  with:
    probe: "true"
    sarif-file: piton.sarif
```

If an upstream MCP server edits a tool schema or injects hidden prompt instructions, the PR fails before your `agentgateway` policy ever ships.
