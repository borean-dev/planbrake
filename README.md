# PlanBrake

> Stop accidental Terraform & OpenTofu database replacements, stateful deletes, and mass destroys in CI — deterministic `plan.json` policy engine with zero secret exposure.

**Live Browser Analyzer & Hosted Team Workspaces:** [https://planbrake.borean.dev](https://planbrake.borean.dev)

## Features

- **12 Destructive-Change Guard Rules (`PB001`–`PB012`)** — catches stateful database/storage/KMS replacements (`aws_db_instance`, `aws_rds_cluster`, `aws_s3_bucket`, `aws_kms_key`, `google_sql_database_instance`, `azurerm_postgresql_flexible_server`), wildcard IAM/SG rules, blast-radius destroy limits, and protected resource patterns.
- **Secret-Safe by Design** — strips `before`, `after`, `before_sensitive`, `after_sensitive`, and variable values on ingest; never logs or emits plan secret values.
- **Multiple Output Formats** — `text`, `markdown`, `json`, `sarif`, `github` annotations, and `svg` blast-radius summary.
- **Zero Dependencies** — pure TypeScript, Node-compatible MCP server.

## Quick Start (CLI)

```bash
terraform show -json tfplan > tfplan.json
bun run src/cli.ts check tfplan.json --format markdown --fail-on high
```

## GitHub Action

```yaml
- uses: borean-dev/planbrake@v1
  with:
    plan: tfplan.json
    fail-on: high
```

## Model Context Protocol (MCP) Server

Run over stdio (`planbrake mcp` or via the `.mcpb` Desktop Extension in Releases):

- `analyze_terraform_plan` — evaluates a Terraform/OpenTofu JSON plan against destroy budgets and protected-resource policies.
- `check_protected_resources` — inspects specific resource addresses for destroy/replace hazards.

### Glama MCP Directory

[![PlanBrake MCP server](https://glama.ai/mcp/servers/borean-dev/planbrake/badges/score.svg)](https://glama.ai/mcp/servers/borean-dev/planbrake)

View [PlanBrake on Glama](https://glama.ai/mcp/servers/borean-dev/planbrake) to browse available tools, check its quality score, or test the server online with [MCP Inspector](https://glama.ai/mcp/inspector).

## License

MIT — © 2026 [Borea](https://borean.dev)
