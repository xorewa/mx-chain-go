# SP2-63 — processor/encoding coverage component (conditional)

Baseline 2cdea451f9354a8f87369a8d0b8fd1afe9f878f2. No change to production admission, processor selection, or encoding. The native ordinary multi-transfer experiment covers two distinct fungible assets across each cyclic shard pair, V1 source/V2 receiver and V2 source/V2 receiver. It consumes the actual processor-generated intermediate result, checks the two debits and credits and untouched third shard root/journal. The loaded experimental epoch table has multi-transfer activation coincident with V2; the separate compatibility specimen moves only ordinary ESDT and multi-transfer enablement to epoch zero in a test copy. It is not selected-profile evidence. The existing delayed ordinary single-transfer experiment remains unchanged.

## Inventory of present boundaries

| CF | Native component and qualification | Admission boundary |
|---|---|---|
| 02 | Protected admission recovery, authority constitution, intent retirement and original-owner containment in process/drwa; SP2-28 recovery matrix, SP2-38 retired-deny-token checks | No reopening or terminal authority change inferred from fixture results. Actual SP2-61/49/32 terminal/recovery chain unadmitted. |
| 03 | factory/core/drwaExclusionHistory.go CheckDRWAExclusionHistory; factory/processing/drwaStartupCommitment.go CheckDRWAStartupHistory; original runner exclusion tests (SP2-59); factory rejects enforcement before V2 | Actual selected deployment history and supported profile not yet authenticated. |
| 04 | process/drwa/supplyPolicyAccounting.go supplyAccountingDirection and checkOrdinarySupplyFactors; SP2-48 classified accounting projections, disposal, redemption and fulfilment accounting | Purpose, class and route need independently authenticated canonical observations; fixture accounting is not terminal settlement. |
| 10/11 | process/block/preprocess/transactions.go processNativeTransaction, nativeClassification.go NewMetaClassification/BindNative, processProxy.ProcessSmartContractResult and loaded processor selection; both process.go and processorV2/processV2.go native result generation, out-transfer preprocessing, ESDT parsing, refund and relayer accounting, cross-shard transfer classification and zero-value meta result handling | Ordinary native route uses unchanged upstream consumer. Native regulated carrier classification and enabled-path prerequisites are not established by ordinary SCR processing. No authorization is derived from encoding, data, or a test-only receipt. |

## Questions for coordinator/owner

Which exact admitted T35 processor/profile and authenticated carrier/receipt/settlement evidence set shall bind this inventory to the protected CF families, including the terminal/admin/supply composition? SP2-61, SP2-49 and SP2-32 remain open. The ordinary compatibility evidence is not admission of any of these paths. Preserve the existing fail-closed fences until the selected candidate and canonical observations are provided.
