# SP2-14 TA-SP2-14-1-6 / FINAL-1 — G17.03 profile outcome review

**Scope:** independent, non-executable public expected-outcome supplement to
model v4. This is not an admitted G17.03 case oracle or a runtime result.

## Subject

- G17.03 model v4 commit: `05010d55f9bc4c5c39bfb739c8be799159b6294c`
  (signed G); tree `99566986a101d2b849b332baaf4ab191e025c126`.
- Model document SHA-256:
  `f6dad0e36425aa2110c8f54e53efee5b86e291d019cd4270b7672385d161007c`.
- Associated oracle SHA-256:
  `826490149c68ae650a6da7ba69040a82f0a776724e5db4a4827293d3cf371ff0`.
- These are identity bindings only, verified from committed objects; they do
  not independently adopt the runtime case model or results. The public
  expectations below use the prior independently derived static sources,
  not simulator tests or observed results.

## Expected public outcomes before distribution binding

These are conditional ordinary public configuration and API semantics, not
a list of executable cases.

| Expected property | Selected profile | CLI profile | Source at the retained pinned subject |
|---|---|---|---|
| Public VM version setting | v1.5 for execution and querying | 1.5 for execution and querying | Node dfb05912, cmd/node/config/config.toml:981–996; Simulator dfc2d039, cmd/chainsimulator/config/nodeOverrideDefault.toml:6–7 |
| Public base issuing-cost setting | 5000000000000000000 | 50000000000000000 | Node dfb05912, cmd/node/config/systemSmartContractsConfig.toml:18–19; Simulator dfc2d039, nodeOverrideDefault.toml:3 |
| Public hash and serialization settings | blake2b; gogo protobuf | Same, absent an admitted relevant override | Node dfb05912, cmd/node/config/config.toml:888–904 |
| Ordinary read response representation | Successful ordinary response reports its own value; VM status string represents the underlying typed status | Same | Node dfb05912, facade/nodeFacade.go:486–493,769–772; Common f15e7a9f, returnCodes.go:5–19,37–51 |
| Defensive read-only contract | A read-only operation must not change committed state | Same | Required invariant; not an assertion of actual runtime isolation or a source-level proof |

The source configuration identity and override precedence must be reconciled
on the exact final selected package. These ordinary public expectations
do not assert specific live-state, execution, per-receiver or security
sensitivity outcomes.

## Held bindings and review

The six public-group digests, acquisition-tree digests/counts and
configuration input hashes are intentionally absent from this supplement.
After publication and F1 package preparation, bind their exact source
and effective configuration separately, re-derive affected expectations
if source or values changed, and obtain independent review. Do not use
this supplement to replace the case oracle, satisfy its admission guard
or mark TA-SP2-14-1-6/FINAL-1 closed. Case-specific execution and isolation
qualification remain outside this supplement.
