# CarveTrace CLI

Operator CLI — retention, reconcile, evidence, key, lifecycle

## Subcommands

- `carvetrace retention apply` — apply a YAML retention policy to a chain
- `carvetrace reconcile` — diff a `.ctp` against an external source-of-truth
  (JDBC / CSV / JSON) ; produces JSON or Markdown report.
  See [`carvetrace/docs/reconcile-guide.md`](../carvetrace/docs/reconcile-guide.md).
- `carvetrace evidence` — package events into a `.ctp` evidence file
- `carvetrace key` — generate / inspect / rotate signing keys (software + PKCS#11)
- `carvetrace migrate` — one-shot migration from a legacy source
- `carvetrace anchor` — RFC 3161 timestamp anchoring against an external TSA
- `carvetrace cluster status` — runbook helper (full RPC orchestration deferred)

## License

Apache 2.0. See LICENSE file at the repository root.

## Status

Part of the **REPACKAGING.FULL** CarveTrace pivot — see
`carvetrace/docs/carvetrace_technical_spec_v3.1.md` for the architectural overview.

Cross-impl harness 28/28 byte-identical preserved by construction (preimage encoding
unchanged from `carvetrace-protocol` v3.0).

## Usage

See `carvetrace-samples/` for working sample apps that exercise this module.

