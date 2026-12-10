package drwa

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeVM "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Independent literal S03 method cases from the admitted SP2-06 synthetic
// contract. The inputs are labelled test observations, not provider evidence.
type qualR24ContractMethod struct {
	name    string
	at      HeaderMilliseconds
	payment syntheticPaymentAssessment
	final   bool
}

func qualR24ContractMethods() []qualR24ContractMethod {
	return []qualR24ContractMethod{
		{"S1 provisional", 60001, syntheticPaymentAssessment{method: "S1", matched: true, undisputed: true}, false},
		{"S1 final", 60001, syntheticPaymentAssessment{method: "S1", matched: true, undisputed: true, canonical: true}, true},
		{"S2 provisional", 60000, syntheticPaymentAssessment{method: "S2", matched: true, undisputed: true, captured: true, reconciled: true, capturedAt: 1}, false},
		{"S2 final", 60001, syntheticPaymentAssessment{method: "S2", matched: true, undisputed: true, captured: true, reconciled: true, capturedAt: 1}, true},
		{"S3 document only", 60001, syntheticPaymentAssessment{method: "S3", matched: true, undisputed: true, reconciled: true}, false},
		{"S3 final", 60001, syntheticPaymentAssessment{method: "S3", matched: true, undisputed: true, receivingEvidence: true, reconciled: true}, true},
	}
}

// 48.5 / A L3044-3069, L3119, L9729-9738: compose the actual detached
// selected S03/S04/S05 assessment results with the existing conditional
// programme predicate, rather than treating a scalar fixture as fulfilment.
// No route is installed, certificate presented, supply effect executed or
// OPEN redemption offered. The other positive fields are expressly test-only
// suppliers to the existing predicate, not observed native authority.
func TestQualR24SP248SelectedContractsComposition(t *testing.T) {
	_, codec := qualRemainingCodec(t)
	const amountBytes = 8
	for i := 1; i <= 6; i++ {
		programme := fmt.Sprintf("synthetic-sp2-03-programme-%d", i)
		t.Run(programme, func(t *testing.T) {
			claim := qualSRClaim()
			claim.programme = programme
			origin := qualR24P3SelectedOrigin(t, i)
			if origin == nil {
				origin = bytes.Repeat([]byte{2}, 32)
			}
			body := supplyActionBody{class: supplyOrdinaryDecrease, function: core.BuiltInFunctionESDTLocalBurn,
				family: uint32(core.Fungible), token: []byte(claim.token), origin: origin,
				epoch: 3, cebHash: codec.hasher.Compute("synthetic CEB"), quantity: new(big.Int).Set(claim.quantity),
				actionNonce: 1, evidence: codec.hasher.Compute("synthetic claim evidence"), validFrom: 1, validUntil: 100000}
			view := lifecycleReadView{token: body.token, cebHash: body.cebHash, cebEpoch: body.epoch, supplyOrigin: body.origin,
				tokenType: body.family, activation: "Active", lifecycle: "OPEN", closurePlan: []byte(qualR24P3SelectedPlan(i))}
			input := &vmcommon.ContractCallInput{Function: body.function, RecipientAddr: body.origin,
				VMInput: vmcommon.VMInput{CallerAddr: body.origin, CallType: nativeVM.DirectCall, CallValue: big.NewInt(0),
					Arguments: [][]byte{body.token, body.quantity.Bytes()}}}
			digest, err := exactSupplyBody(codec, body, input, amountBytes)
			require.NoError(t, err)

			// Exact previously selected S01 factor shape; no new wire mask.
			factors := ordinarySupplyFactorTable{required: supplyFactorB3 | supplyFactorC1 | supplyFactorC4 | supplyFactorD1 | supplyFactorE1,
				notApplicable: supplyFactorC2 | supplyFactorC3}
			base := supplyActionPolicy{scope: []byte(programme), digest: digest, profileResolved: true, capability: true,
				nativeOriginSigned: true, normalPlane: true, tokenSupplyDecreaseClear: true, ordinaryLifecycleAllowed: true,
				factors: factors, positive: factors.required, disposal: disposalApplies, disposalObservation: disposalObservedClear,
				redemptionRequirementsMet: true}
			observation := supplyProgrammeObservation{scope: base.scope, digest: digest, class: body.class,
				increase: supplyProgrammeRow{factors: factors, setup: true, open: true}, decrease: supplyProgrammeRow{factors: factors, open: true},
				disposal: base.disposal, redemptionUse: supplyNoOpenRedemption}
			design, err := syntheticTerminalDesignFor(programme)
			require.NoError(t, err)
			if i == 2 {
				require.Equal(t, qualR24P3SelectedOrigin(t, 2), body.origin)
			}
			if i == 1 {
				require.Equal(t, syntheticOpenRedemptionNotAdmitted, design.openRedemption)
			} else {
				require.Equal(t, syntheticOpenRedemptionNotOffered, design.openRedemption)
			}

			// SP2-05/S04: current canonical denominator, not pending-mint
			// stock. The proposed decrease is a detached projection only.
			prior := &supplyAccounting{cumulativeIssued: big.NewInt(500), liveSupply: big.NewInt(400), nextSupplyNonce: 1}
			after, err := prior.projectClassified(body.class, body.function, body.actionNonce, body.quantity, big.NewInt(1000), amountBytes)
			require.NoError(t, err)
			require.Equal(t, big.NewInt(396), after.liveSupply)
			require.Equal(t, big.NewInt(500), after.cumulativeIssued)
			coord := syntheticHoldingsCoordinate{programme, "synthetic-investor", 1, 2, 3, 60001}
			snapshot := syntheticHoldingsSnapshot{programme: programme, subject: coord.subject, policyVersion: 1, recordVersion: 2, supplyVersion: 3,
				at: coord.at, canonicalSupply: new(big.Int).Set(prior.liveSupply), reconciled: true,
				interests: []syntheticHoldingInterest{{"synthetic-direct", coord.subject, big.NewInt(50)}, {"synthetic-custody", coord.subject, big.NewInt(20)}}}
			require.NoError(t, assessSyntheticSupplyHoldings(coord, snapshot, after.liveSupply, 10, amountBytes))

			// The conditional predicate must require BOTH independently
			// assessed inputs. This is not an operational programme reader.
			check := func(t *testing.T, action supplyActionBody, p supplyActionPolicy, obs supplyProgrammeObservation,
				expected syntheticHoldingsCoordinate, holdings syntheticHoldingsSnapshot, claimErr error, want bool) {
				t.Helper()
				p.ownershipClear = assessSyntheticSupplyHoldings(expected, holdings, after.liveSupply, 10, amountBytes) == nil
				p.fulfilmentBound = claimErr == nil
				err := validateSupplyProgramme(codec, action, view, p, obs, expected.at, amountBytes)
				if want {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, errSupplyAccounting)
				}
			}

			for _, method := range qualR24ContractMethods() {
				t.Run(method.name, func(t *testing.T) {
					methodCoord, methodSnapshot := coord, snapshot
					methodCoord.at, methodSnapshot.at = method.at, method.at
					a := qualSRClaimAssessment(claim)
					a.payment = method.payment
					claimErr := assessSyntheticClaimSet([]syntheticClaimBinding{claim}, []syntheticClaimAssessment{a}, method.at, 10, amountBytes)
					if method.final {
						require.NoError(t, claimErr)
					} else {
						require.ErrorIs(t, claimErr, errSupplyAccounting)
					}
					check(t, body, base, observation, methodCoord, methodSnapshot, claimErr, method.final)
					if !method.final {
						return
					}
					// No excess or provisional payment can substitute for
					// the exact attached claim or independent records.
					for name, alter := range map[string]func(*syntheticClaimAssessment){
						"partial":              func(a *syntheticClaimAssessment) { a.fulfilled = big.NewInt(3) },
						"default":              func(a *syntheticClaimAssessment) { a.defaulted = true },
						"noncash":              func(a *syntheticClaimAssessment) { a.noncash = true },
						"returned":             func(a *syntheticClaimAssessment) { a.payment.returned = true },
						"unreviewed":           func(a *syntheticClaimAssessment) { a.independentlyReviewed = false },
						"wrong selected units": func(a *syntheticClaimAssessment) { a.binding.units = "other" },
					} {
						t.Run(name, func(t *testing.T) {
							bad := a
							alter(&bad)
							claimErr := assessSyntheticClaimSet([]syntheticClaimBinding{claim}, []syntheticClaimAssessment{bad}, method.at, 10, amountBytes)
							require.ErrorIs(t, claimErr, errSupplyAccounting)
							check(t, body, base, observation, methodCoord, methodSnapshot, claimErr, false)
						})
					}
					// Committed unresolved acquisition raises holdings to
					// exactly 80/400. The prospective 396 denominator
					// exceeds the selected percentage, even though the
					// pre-assessment is clear; keep the existing units.
					exposed := methodSnapshot
					exposed.interests = append(append([]syntheticHoldingInterest(nil), snapshot.interests...),
						syntheticHoldingInterest{"synthetic-inbound", coord.subject, big.NewInt(10)})
					total, err := assessSyntheticHoldings(methodCoord, exposed, 10, amountBytes)
					require.NoError(t, err)
					require.Equal(t, big.NewInt(80), total)
					require.ErrorIs(t, assessSyntheticSupplyHoldings(methodCoord, exposed, after.liveSupply, 10, amountBytes), errSupplyAccounting)
					check(t, body, base, observation, methodCoord, exposed, claimErr, false)
					stale := methodSnapshot
					stale.recordVersion++
					check(t, body, base, observation, methodCoord, stale, claimErr, false)
					require.Equal(t, big.NewInt(400), exposed.canonicalSupply)
					require.Len(t, exposed.interests, 3)
				})
			}

			// The separately selected claim-free unit determination is
			// not a discharge of the attached claim above. Test a distinct
			// claim-free selection with its exact named independent record.
			free := qualSRClaimFree(programme)
			freeBody := body
			freeBody.evidence = codec.hasher.Compute(free.evidence)
			freeDigest, err := exactSupplyBody(codec, freeBody, input, amountBytes)
			require.NoError(t, err)
			require.NotEqual(t, digest, freeDigest)
			freePolicy, freeObservation := base, observation
			freePolicy.digest, freeObservation.digest = freeDigest, freeDigest
			freeErr := assessSyntheticClaimFree(programme, free.unitSelection, free)
			require.NoError(t, freeErr)
			check(t, freeBody, freePolicy, freeObservation, coord, snapshot, freeErr, true)
			// A selection for the other exact digest cannot meet the
			// attached-claim policy binding.
			check(t, body, base, freeObservation, coord, snapshot, freeErr, false)
			freeErr = assessSyntheticClaimFree(programme, "other-lot", free)
			require.ErrorIs(t, freeErr, errSupplyAccounting)
			check(t, freeBody, freePolicy, freeObservation, coord, snapshot, freeErr, false)
			free.independentlyReviewed = false
			freeErr = assessSyntheticClaimFree(programme, free.unitSelection, free)
			require.ErrorIs(t, freeErr, errSupplyAccounting)
			check(t, freeBody, freePolicy, freeObservation, coord, snapshot, freeErr, false)

			// No actual state mutation/settlement or authorization results.
			require.Equal(t, big.NewInt(400), prior.liveSupply)
			require.Equal(t, big.NewInt(500), prior.cumulativeIssued)
			require.Equal(t, uint64(1), prior.nextSupplyNonce)
			require.Equal(t, big.NewInt(4), claim.quantity)
			require.Equal(t, big.NewInt(400), snapshot.canonicalSupply)
			require.Len(t, snapshot.interests, 2)
		})
	}
}

// S03 external settlement obligations, for the same six synthetic policies.
// Final payment alone cannot authorize delivery or refund; this exercises the
// actual selected contract, not the earlier scalar oracle. No external
// operation is sent and no native settlement observation is constructed.
func TestQualR24SP248SelectedSettlementContractsComposition(t *testing.T) {
	for i := 1; i <= 6; i++ {
		programme := fmt.Sprintf("synthetic-sp2-03-programme-%d", i)
		t.Run(programme, func(t *testing.T) {
			b := qualSRSettlement()
			b.programme, b.asOf, b.expiry = programme, 1, 100000
			for _, method := range qualR24ContractMethods() {
				t.Run(method.name, func(t *testing.T) {
					a := syntheticDeliveryAssessment{binding: b, payment: method.payment, currentPermissions: true, lawfulSigner: true,
						exactNativeAuthorization: true, reconciledBeforeContinuation: true}
					err := assessSyntheticDelivery(b, a, method.at, 8)
					if method.final {
						require.NoError(t, err)
					} else {
						require.ErrorIs(t, err, errSupplyAccounting)
						return
					}
					a.priorSubmissionPossible = true
					require.ErrorIs(t, assessSyntheticDelivery(b, a, method.at, 8), errSupplyAccounting)
					refund := syntheticRefundAssessment{binding: b, destination: b.payer, asset: b.asset, currency: b.currency,
						originalPayerAuthenticated: true, paymentReconciled: true, independentApproval: true, fundingRetained: true}
					require.ErrorIs(t, assessSyntheticRefund(b, refund, 8), errSupplyAccounting, "matched payment plus ambiguity is not refund authority")
					refund.deliveryRejected = true
					require.ErrorIs(t, assessSyntheticRefund(b, refund, 8), errSupplyAccounting, "live authorization remains")
					refund.allAuthorizationsExtinguished = true
					require.NoError(t, assessSyntheticRefund(b, refund, 8))

					continuation := syntheticSettlementContinuation{binding: b, paymentEvidenceCurrent: true, canonicalBurnEvidenceCurrent: true,
						methodFinalPaid: true}
					outcome, err := assessSyntheticSettlementContinuation(b, continuation, 8)
					require.NoError(t, err)
					require.Equal(t, syntheticSettlementObligations{retainFunding: true, reconcileBurn: true, preventDuplicatePayoutOrResale: true}, outcome)
					continuation.canonicallyBurned, continuation.paymentReversed = true, true
					outcome, err = assessSyntheticSettlementContinuation(b, continuation, 8)
					require.NoError(t, err)
					require.Equal(t, syntheticSettlementObligations{retainFunding: true, escalateIncident: true}, outcome)
					continuation.canonicalBurnEvidenceCurrent = false
					outcome, err = assessSyntheticSettlementContinuation(b, continuation, 8)
					require.ErrorIs(t, err, errSupplyAccounting)
					require.Equal(t, syntheticSettlementObligations{}, outcome)
				})
			}
			require.Equal(t, big.NewInt(4), b.quantity)
			require.Equal(t, big.NewInt(10), b.amount)
		})
	}
}
