package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-79 AM-002/004/005: a prepared but uncommitted source candidate
// must not become a durable registration or funding phase. The retained
// measured schedule and creator are synthetic component fixtures. Reopening
// the selected committed root is not proof of power-loss or canonicality.
func TestQualDefectsSP279PrecommitFundingDiskBoundary(t *testing.T) {
	for _, balanced := range []bool{false, true} {
		mode := "ordinary-data-trie"
		if balanced {
			mode = "balanced-data-trie"
		}
		t.Run(mode, func(t *testing.T) {
			for _, abort := range []bool{false, true} {
				name := "discard-uncommitted-view"
				if abort {
					name = "abort-before-reopen"
				}
				t.Run(name, func(t *testing.T) {
					prices, raw, ordinary := r41SP279MeasuredPrices(t)
					provider, _ := r41SP279NativeMeasuredNotifier(t, prices, raw, ordinary)
					const retained, pending, shards = "ABCDEFGHIJ-0a1b2c", "OTHER-abcdef", uint32(3)
					price := prices[RegistryDeltaCarrierClass]
					leg := price.Destination + price.Completion
					total := price.Source + uint64(shards)*leg
					require.Positive(t, total)
					path := filepath.Join(t.TempDir(), "meta")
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
					unrelatedKey := []byte("fixture/SP279/unrelated")
					unrelatedValue := []byte("ordinary-record-preserved")
					qualRecordPut(t, store, unrelatedKey, unrelatedValue)
					_, err = store.Commit()
					require.NoError(t, err)
					w := &sp279World{t: t, store: store, hasher: blake2b.NewBlake2b(),
						block:  &sp223Block{epoch: 10, hash: []byte("block"), header: []byte("header")},
						limits: sp223Ample(), prices: provider}
					var registration *RegistryRegistration
					var boundary *RollbackContainment
					bind := func() {
						t.Helper()
						w.store = store
						w.prices, err = NewGasScheduleCarrierPricing(provider.schedule)
						require.NoError(t, err)
						w.build()
						registration, boundary, err = NewRegistryRegistration(store,
							&testscommon.ShardsCoordinatorMock{NoShards: shards, CurrentShard: core.MetachainShardId}, 8)
						require.NoError(t, err)
						require.NoError(t, registration.SetCarrierFunding(w.funding))
					}
					bind()
					nativeRecord := func(token string) []byte {
						t.Helper()
						a, err := store.GetExistingAccount(core.ESDTSCAddress)
						require.NoError(t, err)
						value, _, err := a.(state.UserAccountHandler).RetrieveValue([]byte(token))
						require.NoError(t, err)
						return value
					}
					funding := func(token string, ordinal uint64) *CarrierFundingState {
						t.Helper()
						record, err := w.funding.Read(RegistryDeltaCarrierClass, registryDeltaEffect([]byte(token), ordinal))
						require.NoError(t, err)
						return record
					}
					checkOutput := func(output *vmcommon.VMOutput, token string, ordinal uint64) {
						t.Helper()
						require.NotNil(t, output)
						require.Equal(t, vmcommon.Ok, output.ReturnCode)
						require.Zero(t, output.GasRemaining)
						deltas := sp279Deltas(t, output)
						require.Len(t, deltas, int(shards))
						for shard := uint32(0); shard < shards; shard++ {
							delta, present := deltas[shard]
							require.True(t, present)
							require.Equal(t, leg, delta.GasLimit)
							require.Equal(t, vmData.AsynchronousCall, delta.CallType)
							require.Equal(t, core.ESDTSCAddress, delta.SenderAddress)
							member := binary.BigEndian.AppendUint64([]byte(token), ordinal)
							delivery := append(bytes.Clone(member), byte(shard))
							require.Equal(t, []byte("@"+hex.EncodeToString(delivery)+"@"+hex.EncodeToString(member)), delta.AsyncData)
							require.Equal(t, []byte(RegistryDeltaFunctionName+"@"+hex.EncodeToString([]byte(token))+"@"+hex.EncodeToString(member[len(token):])+"@"+hex.EncodeToString(binary.BigEndian.AppendUint64(nil, price.Destination))), delta.Data)
							require.Zero(t, delta.Value.Sign())
						}
					}
					require.NoError(t, registration.RegisterToken(sp279Creator(retained, total)))
					roots, outputs, err := boundary.Commit()
					require.NoError(t, err)
					require.Len(t, roots, 1)
					require.Len(t, outputs, 1)
					checkOutput(outputs[0], retained, 0)
					base := bytes.Clone(roots[0])
					prior := funding(retained, 0)
					require.NotNil(t, prior)
					require.NotEmpty(t, prior.Identity)
					want := &CarrierFundingState{Identity: bytes.Clone(prior.Identity), Price: price,
						Legs: shards, Phase: CarrierOpen, Outcomes: make([]byte, 32)}
					require.Equal(t, want, prior)
					checkState := func(hasPending bool) {
						t.Helper()
						require.Equal(t, want, funding(retained, 0))
						require.Equal(t, []byte{1}, qualRegistryValue(t, store, registryMemberKeyPrefix+retained))
						require.Equal(t, []byte(retained), qualRegistryValue(t, store, string(registryEntryKey(0))))
						require.Equal(t, []byte("native-token-record"), nativeRecord(retained))
						require.Equal(t, unrelatedValue, qualRegistryValue(t, store, string(unrelatedKey)))
						if hasPending {
							require.Equal(t, want, funding(pending, 1))
							require.Equal(t, []byte{1}, qualRegistryValue(t, store, registryMemberKeyPrefix+pending))
							require.Equal(t, []byte(pending), qualRegistryValue(t, store, string(registryEntryKey(1))))
							require.Equal(t, []byte("native-token-record"), nativeRecord(pending))
							require.Equal(t, binary.BigEndian.AppendUint64(nil, 2), qualRegistryValue(t, store, registryCountKey))
						} else {
							require.Nil(t, funding(pending, 1))
							require.Empty(t, qualRegistryValue(t, store, registryMemberKeyPrefix+pending))
							require.Empty(t, qualRegistryValue(t, store, string(registryEntryKey(1))))
							require.Empty(t, nativeRecord(pending))
							require.Equal(t, binary.BigEndian.AppendUint64(nil, 1), qualRegistryValue(t, store, registryCountKey))
						}
					}
					bind()
					checkState(false)
					require.NoError(t, registration.RegisterToken(sp279Creator(pending, total)))
					require.NotEqual(t, base, w.root())
					require.Positive(t, store.JournalLen())
					checkState(true)
					require.Len(t, boundary.outputs, 1, "prepared output still contained")
					checkOutput(boundary.outputs[0], pending, 1)
					if abort {
						require.NoError(t, boundary.Abort())
						checkState(false)
						require.Equal(t, base, w.root())
						require.Zero(t, store.JournalLen())
						root, out, err := boundary.Commit()
						require.True(t, err == ErrExecutionClosed)
						require.Nil(t, root)
						require.Nil(t, out)
						require.Empty(t, boundary.outputs)
						require.Equal(t, base, w.root())
						require.Zero(t, store.JournalLen())
					}

					// No commit of the second candidate. Reopen using only
					// the first committed root, not the dirty in-memory root.
					closeStore()
					store, closeStore = qualConvergenceDiskOpen(t, path, balanced)
					require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(base)))
					bind()
					require.Equal(t, base, w.root())
					require.Zero(t, store.JournalLen())
					checkState(false)

					// Refusal then accepted retry: only the latter may
					// release the one funded registration output.
					err = registration.RegisterToken(sp279Creator(pending, total-1))
					require.True(t, err == ErrCarrierUnderfunded)
					require.Equal(t, base, w.root())
					require.Zero(t, store.JournalLen())
					require.Empty(t, boundary.outputs)
					checkState(false)
					require.NoError(t, registration.RegisterToken(sp279Creator(pending, total)))
					roots, outputs, err = boundary.Commit()
					require.NoError(t, err)
					require.Len(t, roots, 1)
					require.Len(t, outputs, 1)
					checkOutput(outputs[0], pending, 1)
					require.NotEqual(t, base, roots[0])
					committed := bytes.Clone(roots[0])
					closeStore()
					store, closeStore = qualConvergenceDiskOpen(t, path, balanced)
					require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(committed)))
					bind()
					checkState(true)
					require.Equal(t, committed, w.root())
					require.Zero(t, store.JournalLen())
				})
			}
		})
	}
}
