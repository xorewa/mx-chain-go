package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The local registry component can apply an actual funded redrive across
// disk reopen. The selected source and destination roots are fixture roots;
// this intentionally does not construct or authenticate a canonical return.
func TestQualDefectsSP279RedriveDeliveryAcrossDiskReopen(t *testing.T) {
	const token, shards = "ABCDEFGHIJ-0a1b2c", uint32(3)
	for _, balanced := range []bool{false, true} {
		mode := "ordinary-data-trie"
		if balanced {
			mode = "balanced-data-trie"
		}
		t.Run(mode, func(t *testing.T) {
			for _, originalFirst := range []bool{false, true} {
				order := "redrive-first"
				if originalFirst {
					order = "original-first"
				}
				t.Run(order, func(t *testing.T) {
					prices, raw, ordinary := r41SP279MeasuredPrices(t)
					provider, upgrade := r41SP279NativeMeasuredNotifier(t, prices, raw, ordinary)
					price := prices[RegistryDeltaCarrierClass]
					leg := price.Destination + price.Completion
					redriveCost := price.Source + leg
					require.Positive(t, redriveCost)
					total := price.Source + uint64(shards)*leg
					base := t.TempDir()
					metaPath := filepath.Join(base, "meta")
					meta, closeMeta := qualConvergenceDiskOpen(t, metaPath, balanced)
					protected, err := newProtectedState(meta)
					require.NoError(t, err)
					require.NoError(t, protected.provisionGenesis())
					qualRecordPut(t, meta, []byte(scopedAdmissionPrefix+"exempt"), make([]byte, 16))
					budget := binary.BigEndian.AppendUint64(nil, 1)
					budget = binary.BigEndian.AppendUint64(budget, uint64(len(sp223BudgetKey)+32))
					budget = binary.BigEndian.AppendUint64(budget, 10)
					budget = binary.BigEndian.AppendUint64(budget, 0)
					qualRecordPut(t, meta, []byte(sp223BudgetKey), budget)
					_, err = meta.Commit()
					require.NoError(t, err)
					w := &sp279World{t: t, store: meta, hasher: blake2b.NewBlake2b(),
						block:  &sp223Block{epoch: 10, hash: []byte("block"), header: []byte("header")},
						limits: sp223Ample(), prices: provider}
					w.build()
					registration, boundary, err := NewRegistryRegistration(meta,
						&testscommon.ShardsCoordinatorMock{NoShards: shards, CurrentShard: core.MetachainShardId}, 8)
					require.NoError(t, err)
					require.NoError(t, registration.SetCarrierFunding(w.funding))
					require.NoError(t, registration.RegisterToken(sp279Creator(token, total)))
					roots, outputs, err := boundary.Commit()
					require.NoError(t, err)
					require.Len(t, roots, 1)
					require.Len(t, outputs, 1)
					require.Zero(t, outputs[0].GasRemaining)
					originals := sp279Deltas(t, outputs[0])
					require.Len(t, originals, int(shards))
					member := registryDeltaEffect([]byte(token), 0)
					initial := w.state(RegistryDeltaCarrierClass, string(member))
					require.NotNil(t, initial)
					require.NotEmpty(t, initial.Identity)
					want := CarrierFundingState{Identity: bytes.Clone(initial.Identity), Price: price,
						Legs: shards, Phase: CarrierOpen, Outcomes: make([]byte, 32)}
					require.Equal(t, &want, initial)
					upgrade()
					w.block.epoch = 11
					metaRoot := bytes.Clone(roots[0])
					reopenMeta := func() {
						t.Helper()
						require.Equal(t, metaRoot, w.root())
						require.Zero(t, meta.JournalLen())
						closeMeta()
						meta, closeMeta = qualConvergenceDiskOpen(t, metaPath, balanced)
						require.NoError(t, meta.RecreateTrie(holders.NewDefaultRootHashesHolder(metaRoot)))
						w.store = meta
						w.prices, err = NewGasScheduleCarrierPricing(provider.schedule)
						require.NoError(t, err)
						w.build()
						require.Equal(t, metaRoot, w.root())
						require.Zero(t, meta.JournalLen())
						require.Equal(t, &want, w.state(RegistryDeltaCarrierClass, string(member)))
						require.Equal(t, []byte{1}, qualRegistryValue(t, meta, registryMemberKeyPrefix+token))
						require.Equal(t, binary.BigEndian.AppendUint64(nil, 1), qualRegistryValue(t, meta, registryCountKey))
					}
					reopenMeta()
					quote, err := w.funding.Quote(RegistryDeltaCarrierClass, shards)
					require.True(t, err == ErrCarrierFunding)
					require.Zero(t, quote)
					require.Equal(t, metaRoot, w.root())
					require.Zero(t, meta.JournalLen())
					for shard := uint32(0); shard < shards; shard++ {
						// The active price is absent; the exact retained source
						// and leg work must pay for this new redrive.
						redrive := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
						left, err := w.funding.RedriveRegistryDelta(redrive, []byte(token), 0, shard, shards, redriveCost-1)
						require.True(t, err == ErrCarrierUnderfunded)
						require.Zero(t, left)
						require.Equal(t, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, redrive)
						require.Equal(t, metaRoot, w.root())
						require.Zero(t, meta.JournalLen())
						require.Equal(t, &want, w.state(RegistryDeltaCarrierClass, string(member)))
						left, err = w.funding.RedriveRegistryDelta(redrive, []byte(token), 0, shard, shards, redriveCost)
						require.NoError(t, err)
						require.Zero(t, left)
						emitted := sp279Deltas(t, redrive)
						require.Len(t, emitted, 1)
						resend, present := emitted[shard]
						require.True(t, present)
						original, present := originals[shard]
						require.True(t, present)
						expected := original
						expected.Index = 0 // empty redrive output before the append
						require.Equal(t, expected, resend)
						require.Equal(t, leg, resend.GasLimit)
						// Persist the actual emitted output transfers in the existing
						// native disk storage unit. JSON is only the fixture's
						// lossless archival representation, not a wire/receipt
						// format or an authenticated transport.
						deliveryPath := filepath.Join(base, "deliveries", strconv.FormatUint(uint64(shard), 10))
						openDelivery := func() storage.Storer {
							t.Helper()
							cache, err := storageunit.NewCache(storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 100})
							require.NoError(t, err)
							persister, err := storageunit.NewDB(storageunit.ArgDB{DBType: storageunit.LvlDBSerial,
								Path: deliveryPath, BatchDelaySeconds: 5, MaxBatchSize: 10, MaxOpenFiles: 10})
							require.NoError(t, err)
							unit, err := storageunit.NewStorageUnit(cache, persister)
							require.NoError(t, err)
							return unit
						}
						observedTransfers := map[string]vmcommon.OutputTransfer{"original": original, "redrive": resend}
						observedBytes := make(map[string][]byte, 2)
						deliveryStore := openDelivery()
						for _, name := range []string{"original", "redrive"} {
							raw, err := json.Marshal(observedTransfers[name])
							require.NoError(t, err)
							require.NoError(t, deliveryStore.Put([]byte(name), raw))
							observedBytes[name] = bytes.Clone(raw)
						}
						require.NoError(t, deliveryStore.Close())
						// No original store/cache is retained. The in-memory
						// observations serve only as independent comparisons;
						// delivery uses a newly decoded disk value each time.
						readDelivery := func(name string) vmcommon.OutputTransfer {
							t.Helper()
							fresh := openDelivery()
							raw, err := fresh.Get([]byte(name))
							require.NoError(t, err)
							require.NoError(t, fresh.Close())
							require.Equal(t, observedBytes[name], raw)
							var decoded vmcommon.OutputTransfer
							require.NoError(t, json.Unmarshal(raw, &decoded))
							require.Equal(t, observedTransfers[name], decoded)
							return decoded
						}
						want.Redrives++
						require.Equal(t, &want, w.state(RegistryDeltaCarrierClass, string(member)))
						nextRoot, err := meta.Commit()
						require.NoError(t, err)
						require.NotEqual(t, metaRoot, nextRoot)
						metaRoot = bytes.Clone(nextRoot)
						reopenMeta()

						path := filepath.Join(base, "shard", strconv.FormatUint(uint64(shard), 10))
						local, closeLocal := qualConvergenceDiskOpen(t, path, balanced)
						protected, err := newProtectedState(local)
						require.NoError(t, err)
						require.NoError(t, protected.provisionGenesis())
						unrelatedKey := "fixture/SP279/redrive-unrelated"
						unrelated := []byte("untouched")
						qualRecordPut(t, local, []byte(unrelatedKey), unrelated)
						localRoot, err := local.Commit()
						require.NoError(t, err)
						registry, err := NewShardRegistry(local, shard)
						require.NoError(t, err)
						require.NoError(t, registry.BeginExecution())
						reopenLocal := func() {
							t.Helper()
							closeLocal()
							local, closeLocal = qualConvergenceDiskOpen(t, path, balanced)
							require.NoError(t, local.RecreateTrie(holders.NewDefaultRootHashesHolder(localRoot)))
							registry, err = NewShardRegistry(local, shard)
							require.NoError(t, err)
							require.NoError(t, registry.BeginExecution())
							require.Zero(t, local.JournalLen())
							observed, err := local.RootHash()
							require.NoError(t, err)
							require.Equal(t, localRoot, observed)
						}
						applied := func() {
							t.Helper()
							held, err := registry.ClassifyToken([]byte(token))
							require.NoError(t, err)
							require.True(t, held)
							require.Equal(t, []byte{1}, qualRegistryValue(t, local, string(shardMemberKey([]byte(token)))))
							require.Equal(t, []byte(token), qualRegistryValue(t, local, string(localMembershipEntryKey(0))))
							require.Equal(t, binary.BigEndian.AppendUint64(nil, 1), qualRegistryValue(t, local, localMembershipCountKey))
							require.Equal(t, unrelated, qualRegistryValue(t, local, unrelatedKey))
						}
						deliver := func(delta vmcommon.OutputTransfer) {
							t.Helper()
							// Decode the actual emitted transfer, including its
							// retained destination work. No synthetic callback.
							fields := strings.Split(string(delta.Data), "@")
							require.Len(t, fields, 4)
							require.Equal(t, RegistryDeltaFunctionName, fields[0])
							args := make([][]byte, 3)
							for i, field := range fields[1:] {
								args[i], err = hex.DecodeString(field)
								require.NoError(t, err)
							}
							input := sp222Delta(token, 0)
							input.Arguments, input.CallerAddr = args, delta.SenderAddress
							input.RecipientAddr, input.GasProvided, input.CallType = registryDeltaSystemAddress(shard), delta.GasLimit, delta.CallType
							answer, err := registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, input)
							require.NoError(t, err)
							require.Equal(t, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok,
								GasRemaining: price.Completion, ReturnData: [][]byte{[]byte(token), make([]byte, 8)}}, answer)
							applied()
						}
						held, err := registry.ClassifyToken([]byte(token))
						require.NoError(t, err)
						require.False(t, held)
						require.Equal(t, make([]byte, 8), qualRegistryValue(t, local, localMembershipCountKey))
						first, late := "redrive", "original"
						if originalFirst {
							first, late = "original", "redrive"
						}
						deliver(readDelivery(first))
						require.Positive(t, local.JournalLen())
						newRoot, err := local.Commit()
						require.NoError(t, err)
						require.NotEqual(t, localRoot, newRoot)
						localRoot = bytes.Clone(newRoot)
						reopenLocal()
						applied()
						replay := func(delta vmcommon.OutputTransfer) {
							t.Helper()
							deliver(delta)
							observed, err := local.RootHash()
							require.NoError(t, err)
							require.Equal(t, localRoot, observed)
							require.Zero(t, local.JournalLen())
						}
						replay(readDelivery(late))
						replay(readDelivery("redrive"))
						closeLocal()

						// A local answer exists but no canonical result was
						// supplied. Cold source reopen must still see OPEN,
						// not a source completion or outcome inferred here.
						reopenMeta()
					}
					require.Equal(t, uint64(shards), want.Redrives)
					require.Equal(t, &want, w.state(RegistryDeltaCarrierClass, string(member)))
				})
			}
		})
	}
}
