# SP2-79 — early carrier funding boundaries

Base 2cdea451f9354a8f87369a8d0b8fd1afe9f878f2.
No new pricing or native carrier admission.

process/drwa/carrierFunding.go owns retained pricing, source acceptance,
per-leg outcome/terminal state and funded redrive. Existing
qual_sp279_carrier_funding_test.go includes an independent model and
resource account assertions; qual_sp279_registry_carrier_test.go
qualifies the existing registry carrier component. The new regression
checks independently computed legal quote totals for ordinary fixture
price schedules, repeats the prior schedule after a replacement, and
verifies no effect is created or account root/journal changed. The
fixture numbers are not proposed prices.

| ID | Required input | Options and recommendation |
|---|---|---|
| CF79-1 (Q3 / F06-4 / 46-Q3) | Exact admitted native carrier classes and measured schedule including source, receiving work, mutually exclusive outcome and source completion resources. | A: review bounded measurements for the selected profile and explicitly admit each class/price; B: leave classes without a measured admitted price unavailable. Recommend A for demonstrated experimental classes and B otherwise. No product default. |
| CF79-2 | Actual native carrier, canonical outcome/return evidence, source completion and redrive ownership before P06/setup ACK and SP2-45/46. | A: integrate the already specified durable owner and retained resources only with verified native first-consumer and outcome/completion producers. B: retain conditional components until their source and resource contracts are admitted. Recommend A for proven routes, B pending them. |
| CF79-3 (qualification) | Confirm exact selected integration with SP2-22/23/24/27, the independent model and actual native all-shard carrier qualification. | A: run the full relevant native and ordinary differential with current resource profile, persistence, lawful return and redrive observations; B: retain component tests only until those dependencies are admitted. Recommend A for closing the row. |

No assertion that a test quote is an admitted resource reservation,
settlement or proof of a canonical result. No row acceptance or tracker
change.
