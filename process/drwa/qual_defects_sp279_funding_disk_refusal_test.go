package drwa

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Node-local incomplete-record fixture; not a lawful write, authenticated
// observation, actual storage malfunction or canonical recovery proof. The
// original committed root is selected by this test, never reconstructed from
// the incomplete funding record.
func TestQualDefectsSP279IncompleteFundingColdReopen(t *testing.T) {
	const token = "ABCDEFGHIJ-0a1b2c"
	classes := []string{RegistryDeltaCarrierClass, AdminEffectCarrierClass}
	for _, balanced := range []bool{false, true} {
		for _, affected := range classes {
			for _, missing := range []bool{false, true} {
				t.Run("balanced="+strconv.FormatBool(balanced)+"/class="+affected+"/missing="+strconv.FormatBool(missing), func(t *testing.T) {
					prices, raw, ordinary := r41SP279MeasuredPrices(t)
					provider, _ := r41SP279NativeMeasuredNotifier(t, prices, raw, ordinary)
					fixture := sp232New(t)
					request := fixture.limited()
					path := filepath.Join(t.TempDir(), "accounts")
					store, closeStore := qualConvergenceDiskOpen(t, path, balanced)
					protected, err := newProtectedState(store)
					require.NoError(t, err)
					require.NoError(t, protected.provisionGenesis())
					qualRecordPut(t, store, []byte(scopedAdmissionPrefix+"exempt"), make([]byte, 16))
					budget := binary.BigEndian.AppendUint64(nil, 1)
					budget = binary.BigEndian.AppendUint64(budget, uint64(len(sp223BudgetKey)+32))
					budget = binary.BigEndian.AppendUint64(budget, 10)
					budget = binary.BigEndian.AppendUint64(budget, 0)
					qualRecordPut(t, store, []byte(sp223BudgetKey), budget)
					const unrelated = "fixture/SP279/funding-loss/unrelated"
					qualRecordPut(t, store, []byte(unrelated), []byte("ordinary native bytes"))
					_, err = store.Commit()
					require.NoError(t, err)
					w := &sp279World{t: t, store: store, hasher: blake2b.NewBlake2b(),
						block: &sp223Block{epoch: 10, hash: []byte("block"), header: []byte("header")}, limits: sp223Ample(), prices: provider}
					var admin *AdminEffects
					var open *OpenEffects
					bind := func() {
						t.Helper()
						w.store = store
						w.prices, err = NewGasScheduleCarrierPricing(provider.schedule)
						require.NoError(t, err)
						w.build()
						admin, err = NewAdminEffects(ArgsAdminEffects{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{},
							Hasher: w.hasher, Domain: func() []byte { return fixture.domain }, Funding: w.funding, Block: w.block,
							Evidence: &registrationAckNoEvidence{}, Limits: w.limits, RecordBytes: 4096, Shards: 3})
						require.NoError(t, err)
						open, err = NewOpenEffects(ArgsOpenEffects{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{},
							Hasher: w.hasher, RecordBytes: 4096})
						require.NoError(t, err)
						require.NoError(t, admin.SetOpenEffects(open))
					}
					bind()
					require.NoError(t, open.Initialize(request.TokenID))
					_, err = store.Commit()
					require.NoError(t, err)

					reg, boundary, err := NewRegistryRegistration(store,
						&testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: core.MetachainShardId}, 8)
					require.NoError(t, err)
					require.NoError(t, reg.SetCarrierFunding(w.funding))
					rp := prices[RegistryDeltaCarrierClass]
					require.NoError(t, reg.RegisterToken(sp279Creator(token, rp.Source+3*(rp.Destination+rp.Completion))))
					roots, outputs, err := boundary.Commit()
					require.NoError(t, err)
					require.Len(t, roots, 1)
					require.Len(t, outputs, 1)
					require.Zero(t, outputs[0].GasRemaining)
					regDeltas := sp279Deltas(t, outputs[0])
					require.Len(t, regDeltas, 3)
					ap := prices[AdminEffectCarrierClass]
					out := &vmcommon.VMOutput{}
					adminID, left, err := admin.Open(out, request, ap.Source+3*(ap.Destination+max(ap.Success, ap.Refund)))
					require.NoError(t, err)
					require.Zero(t, left)
					adminDeltas := sp232Transfers(out)
					require.Len(t, adminDeltas, 3)
					openRecord, err := admin.Read(adminID)
					require.NoError(t, err)
					require.NotNil(t, openRecord)
					require.Equal(t, []byte{0}, openRecord.Acknowledged)
					var envelopes [3][]byte
					for leg, delivery := range adminDeltas {
						e := fixture.envelope(delivery)
						require.Equal(t, adminID, e.effectID)
						require.Equal(t, uint32(leg), e.targetShard)
						envelopes[leg] = sp232Frame(fixture.domain, e)
					}

					goodRoot, err := store.Commit()
					require.NoError(t, err)
					require.Equal(t, goodRoot, w.root())
					require.Zero(t, store.JournalLen())
					effects := map[string][]byte{RegistryDeltaCarrierClass: registryDeltaEffect([]byte(token), 0), AdminEffectCarrierClass: adminID}
					keys := make(map[string][]byte, 2)
					records := make(map[string][]byte, 2)
					want := make(map[string]*CarrierFundingState, 2)
					for _, class := range classes {
						binding, err := w.funding.binding(class, effects[class])
						require.NoError(t, err)
						keys[class] = append([]byte(carrierFundingPrefix), binding...)
						records[class] = bytes.Clone(qualRegistryValue(t, store, string(keys[class])))
						require.NotEmpty(t, records[class])
						initial, err := w.funding.Read(class, effects[class])
						require.NoError(t, err)
						require.NotNil(t, initial)
						require.NotEmpty(t, initial.Identity)
						want[class] = &CarrierFundingState{Identity: bytes.Clone(initial.Identity), Price: prices[class],
							Legs: 3, Phase: CarrierOpen, Outcomes: make([]byte, 32)}
						require.Equal(t, want[class], initial)
					}

					// Raw source state other than funding must never be changed by
					// the fixture fault, refusal, retained-root recovery or redrive.
					historyKey := append([]byte(adminHistoryPrefix+"entry@"), adminID...)
					headKey := append([]byte(adminHistoryPrefix+"head@"), request.TokenID...)
					accumulatorKey := append([]byte(openEffectsPrefix), qualRecordFrame(request.TokenID)...)
					memberKey, _, err := open.member(request.TokenID, adminID, openRecord.Commitment)
					require.NoError(t, err)
					protectedBytes := map[string][]byte{
						unrelated:                       []byte("ordinary native bytes"),
						registryMemberKeyPrefix + token: {1},
						string(registryEntryKey(0)):     []byte(token),
						registryCountKey:                binary.BigEndian.AppendUint64(nil, 1),
						string(historyKey):              bytes.Clone(qualRegistryValue(t, store, string(historyKey))),
						string(headKey):                 bytes.Clone(qualRegistryValue(t, store, string(headKey))),
						string(accumulatorKey):          bytes.Clone(qualRegistryValue(t, store, string(accumulatorKey))),
						string(memberKey):               bytes.Clone(openRecord.Commitment),
					}
					for _, value := range protectedBytes {
						require.NotEmpty(t, value)
					}
					checkSource := func() {
						t.Helper()
						for key, expected := range protectedBytes {
							require.Equal(t, expected, qualRegistryValue(t, store, key))
						}
						held, err := admin.Read(adminID)
						require.NoError(t, err)
						require.Equal(t, openRecord, held)
						count, root, err := open.Read(request.TokenID)
						require.NoError(t, err)
						require.EqualValues(t, 1, count)
						require.Nil(t, root)
						for leg, expected := range envelopes {
							got, err := admin.Leg(adminID, uint32(leg))
							require.NoError(t, err)
							require.Equal(t, expected, got)
						}
					}
					check := func(root []byte, incomplete bool, damaged []byte) {
						t.Helper()
						require.Equal(t, root, w.root())
						require.Zero(t, store.JournalLen())
						checkSource()
						for _, class := range classes {
							stored := qualRegistryValue(t, store, string(keys[class]))
							got, err := w.funding.Read(class, effects[class])
							if incomplete && class == affected {
								require.Nil(t, got)
								if missing {
									require.NoError(t, err)
									require.Empty(t, stored)
								} else {
									require.True(t, err == ErrCarrierFunding)
									require.Equal(t, damaged, stored)
								}
							} else {
								require.NoError(t, err)
								require.Equal(t, want[class], got)
								require.Equal(t, records[class], stored)
							}
							require.Equal(t, root, w.root())
							require.Zero(t, store.JournalLen())
						}
					}
					reopen := func(root []byte) {
						t.Helper()
						closeStore()
						store, closeStore = qualConvergenceDiskOpen(t, path, balanced)
						require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
						bind()
					}
					check(goodRoot, false, nil)

					// Only a disposable test account record is shortened or
					// removed to represent a local incomplete retained record.
					var damaged []byte
					if !missing {
						require.Greater(t, len(records[affected]), 1)
						damaged = bytes.Clone(records[affected][:len(records[affected])-1])
					}
					qualRecordPut(t, store, keys[affected], damaged)
					badRoot, err := store.Commit()
					require.NoError(t, err)
					require.NotEqual(t, goodRoot, badRoot)
					reopen(badRoot)
					check(badRoot, true, damaged)

					price := prices[affected]
					cost := price.Source + price.Destination
					if affected == RegistryDeltaCarrierClass {
						cost += price.Completion
					} else {
						cost += max(price.Success, price.Refund)
					}
					redrive := func(output *vmcommon.VMOutput, available uint64) (uint64, error) {
						if affected == RegistryDeltaCarrierClass {
							return w.funding.RedriveRegistryDelta(output, []byte(token), 0, 0, 3, available)
						}
						return admin.Redrive(output, adminID, 0, available)
					}
					result := &vmcommon.VMOutput{}
					left, err = redrive(result, cost)
					expectedErr := ErrCarrierFunding
					if affected == AdminEffectCarrierClass && missing {
						expectedErr = ErrInvalidAdminEffect
					}
					require.True(t, err == expectedErr, "got %v", err)
					require.Zero(t, left)
					require.Equal(t, &vmcommon.VMOutput{}, result)
					check(badRoot, true, damaged)

					// Restore only by selecting the original retained root in
					// a fresh native owner. No record is repaired or invented.
					reopen(goodRoot)
					check(goodRoot, false, nil)
					left, err = redrive(result, cost-1)
					require.True(t, err == ErrCarrierUnderfunded)
					require.Zero(t, left)
					require.Equal(t, &vmcommon.VMOutput{}, result)
					check(goodRoot, false, nil)

					left, err = redrive(result, cost)
					require.NoError(t, err)
					require.Zero(t, left)
					expected := regDeltas[0]
					if affected == AdminEffectCarrierClass {
						expected = adminDeltas[0]
					}
					expected.Index = 0
					require.Len(t, result.OutputAccounts, 1)
					recipient := result.OutputAccounts[string(registryDeltaSystemAddress(0))]
					require.NotNil(t, recipient)
					require.Equal(t, registryDeltaSystemAddress(0), recipient.Address)
					require.Equal(t, []vmcommon.OutputTransfer{expected}, recipient.OutputTransfers)
					want[affected].Redrives = 1
					updated := bytes.Clone(qualRegistryValue(t, store, string(keys[affected])))
					require.NotEqual(t, records[affected], updated)
					records[affected] = updated
					retryRoot, err := store.Commit()
					require.NoError(t, err)
					require.NotEqual(t, goodRoot, retryRoot)
					reopen(retryRoot)
					check(retryRoot, false, nil)
					closeStore()
				})
			}
		}
	}
}
