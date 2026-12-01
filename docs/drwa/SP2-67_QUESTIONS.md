# SP2-67 — D07/O11/AM-014 resource evidence (conditional)

Baseline 2cdea451f9354a8f87369a8d0b8fd1afe9f878f2. Existing SP2-79 synthetic prices are preserved; the new measurement exercises the native account-backed funding owner for ActivationState, AdminEffect, BootstrapState, LifecycleSeal, RegistryDelta and SetupPhase, one and three legs each. Quote, acceptance, one funded redrive, outcomes to terminal, retained count and exact encoded-byte delta are checked. No production code or schedule changes.

Reproduce with:

```sh
go test -count=1 -v -run '^(TestQualF4SP267|TestQualF1SyntheticProfile|TestQualSP238(AdminEffectCarrierWorkMeasured|RegistrationBindingSourceWorkMeasured|BootstrapStateCarrierWorkMeasured|ActivationStateCarrierWorkMeasured)|TestQualSP237LifecycleSealCarrierWorkMeasured)' ./process/drwa
```

Observed on this bounded fixture (not new price recommendations): quote was read/write-free; all six classes added one 254-byte retained key/value, 319 bytes including the pre-existing budget key/value, unchanged through redrive and terminal. Per acceptance two writes totaling 319 bytes and four reads totaling 48 value bytes; redrive and outcome each two writes totaling 319 bytes and three reads totaling 424 value bytes. Fixture reservation: 1,590/2,770 gas units (one/three legs), except AdminEffect 1,390/2,170 where the original driver's acknowledgement accounts for completion separately. Redrive uses the corresponding retained one-leg reservation. Direct funding-owner outcome measurement is not a native admin callback gas estimate. Existing F1 and SP2-38/37 tests separately meter full synthetic source/destination/acknowledgement paths; they do not establish CPU, network or selected-profile limits.

The all-state budget remains shared, rather than a reserved per-programme share; retain records and terminal evidence within the actual physical limits. The measurement establishes neither an admitted workload nor a price.

## Owner question

Which exact D07/O11/AM-014 selected workload and owner-approved parameter/price schedule (Q2–Q7, F06-1, 46-Q3) should be qualified against the actual SP2-29/28/40/61 native paths, including proof verification, bounded repair/return, still-required interpretations, accumulated retention, and incident/write pressure? The SP2-09 resource mechanism alone is not that selection. Preserve the existing fences and report unsupported workloads until actual qualified evidence and competent selection are available. Do not adopt the test prices as defaults.
