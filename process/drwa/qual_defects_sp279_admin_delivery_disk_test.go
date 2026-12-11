package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Test-owned archival storage only; it is not a production transport or
// authenticated result/evidence provider.
func sp279AdminDeliveryArchive(t *testing.T, path string, transfers map[string]vmcommon.OutputTransfer) func(string) vmcommon.OutputTransfer {
	t.Helper()
	open := func() storage.Storer {
		t.Helper()
		cache, err := storageunit.NewCache(storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 100})
		require.NoError(t, err)
		db, err := storageunit.NewDB(storageunit.ArgDB{DBType: storageunit.LvlDBSerial,
			Path: path, BatchDelaySeconds: 5, MaxBatchSize: 10, MaxOpenFiles: 10})
		require.NoError(t, err)
		unit, err := storageunit.NewStorageUnit(cache, db)
		require.NoError(t, err)
		return unit
	}
	expected := make(map[string][]byte, len(transfers))
	unit := open()
	for _, name := range []string{"original", "redrive"} {
		value, ok := transfers[name]
		require.True(t, ok)
		raw, err := json.Marshal(value)
		require.NoError(t, err)
		require.NoError(t, unit.Put([]byte(name), raw))
		expected[name] = bytes.Clone(raw)
	}
	require.NoError(t, unit.Close())
	return func(name string) vmcommon.OutputTransfer {
		t.Helper()
		unit := open()
		raw, err := unit.Get([]byte(name))
		require.NoError(t, err)
		require.Equal(t, expected[name], raw)
		var read vmcommon.OutputTransfer
		require.NoError(t, json.Unmarshal(raw, &read))
		require.Equal(t, transfers[name], read)
		require.NoError(t, unit.Close())
		return read
	}
}

func sp279AdminDiskShard(t *testing.T, store *qualNativeStore, shard uint32) *sp232Shard {
	t.Helper()
	s := &sp232Shard{t: t, id: shard, store: store, holder: sp232Holder(shard, 7), domain: sp232Domain,
		binding: &sp232Binding{held: map[string]struct{}{sp232Context("CURRENT_CEB", 2, nil, nil, nil): {}}}}
	coord, err := sharding.NewMultiShardCoordinator(3, shard)
	require.NoError(t, err)
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(routeBuiltinArgs(store, coord, s.holder))
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	s.builtIns = creator.BuiltInFunctionContainer()
	s.registry, err = NewShardRegistry(store, shard)
	require.NoError(t, err)
	require.NoError(t, s.registry.BeginExecution())
	require.NoError(t, s.builtIns.Add(RegistryDeltaFunctionName, s.registry.DeltaFunction()))
	s.function, err = NewAdminEffectFunction(ArgsAdminEffectFunction{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), Classifier: s.registry, BuiltIns: s.builtIns,
		Shard: shard, ShardOf: coord.ComputeId, Domain: func() []byte { return s.domain }, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, s.builtIns.Add(AdminEffectFunctionName, s.function))
	require.NoError(t, s.function.SetBindingSource(s.binding))
	return s
}

// SP2-79 phase-consistent admin delivery/replay. Uses the established SP2-32
// local component inputs, not an authenticated source or canonical callback.
// Both the delivery and destination cross independent cold disk reopen.
func TestQualDefectsSP279AdminRedriveDeliveryAcrossDisk(t *testing.T) {
	for _, balanced := range []bool{false, true} {
		for _, originalFirst := range []bool{false, true} {
			t.Run("balanced="+strconv.FormatBool(balanced)+"/original-first="+strconv.FormatBool(originalFirst), func(t *testing.T) {
				prices, raw, ordinary := r41SP279MeasuredPrices(t)
				provider, upgrade := r41SP279NativeMeasuredNotifier(t, prices, raw, ordinary)
				price := prices[AdminEffectCarrierClass]
				leg := price.Destination + max(price.Success, price.Refund)
				total := price.Source + 3*leg
				redriveCost := price.Source + leg
				require.Positive(t, redriveCost)
				fixture := sp232New(t)
				request := fixture.limited()
				require.Len(t, request.Legs, 3)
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
				w := &sp279World{t: t, store: meta, hasher: blake2b.NewBlake2b(),
					block: &sp223Block{epoch: 10, hash: []byte("block"), header: []byte("header")}, limits: sp223Ample(), prices: provider}
				var admin *AdminEffects
				var open *OpenEffects
				bind := func() {
					t.Helper()
					w.store = meta
					w.prices, err = NewGasScheduleCarrierPricing(provider.schedule)
					require.NoError(t, err)
					w.build()
					admin, err = NewAdminEffects(ArgsAdminEffects{Accounts: meta, Marshaller: &marshal.GogoProtoMarshalizer{},
						Hasher: w.hasher, Domain: func() []byte { return fixture.domain }, Funding: w.funding, Block: w.block,
						Evidence: &registrationAckNoEvidence{}, Limits: w.limits, RecordBytes: 4096, Shards: 3})
					require.NoError(t, err)
					open, err = NewOpenEffects(ArgsOpenEffects{Accounts: meta, Marshaller: &marshal.GogoProtoMarshalizer{},
						Hasher: w.hasher, RecordBytes: 4096})
					require.NoError(t, err)
					require.NoError(t, admin.SetOpenEffects(open))
				}
				bind()
				require.NoError(t, open.Initialize(request.TokenID))
				_, err = meta.Commit()
				require.NoError(t, err)
				out := &vmcommon.VMOutput{}
				id, left, err := admin.Open(out, request, total)
				require.NoError(t, err)
				require.Zero(t, left)
				originals := sp232Transfers(out)
				require.Len(t, originals, 3)
				wantOpen, err := admin.Read(id)
				require.NoError(t, err)
				require.NotNil(t, wantOpen)
				require.Equal(t, id, wantOpen.EffectID)
				require.Equal(t, []byte{0}, wantOpen.Acknowledged)
				wantFunding := &CarrierFundingState{Identity: w.funding.priceIdentity(AdminEffectCarrierClass, price),
					Price: price, Legs: 3, Phase: CarrierOpen, Outcomes: make([]byte, 32)}
				committed, err := meta.Commit()
				require.NoError(t, err)
				upgrade()
				w.block.epoch = 11
				checkSource := func() {
					t.Helper()
					observed, err := admin.Read(id)
					require.NoError(t, err)
					require.Equal(t, wantOpen, observed)
					require.Equal(t, wantFunding, w.state(AdminEffectCarrierClass, string(id)))
					count, root, err := open.Read(request.TokenID)
					require.NoError(t, err)
					require.EqualValues(t, 1, count)
					require.Nil(t, root)
					require.Equal(t, committed, w.root())
					require.Zero(t, meta.JournalLen())
				}
				reopenSource := func() {
					t.Helper()
					closeMeta()
					meta, closeMeta = qualConvergenceDiskOpen(t, metaPath, balanced)
					require.NoError(t, meta.RecreateTrie(holders.NewDefaultRootHashesHolder(committed)))
					bind()
					checkSource()
				}
				reopenSource()
				quote, err := w.funding.Quote(AdminEffectCarrierClass, 3)
				require.True(t, err == ErrCarrierFunding)
				require.Zero(t, quote)
				checkSource()
				for shard := uint32(0); shard < 3; shard++ {
					resend := &vmcommon.VMOutput{}
					left, err := admin.Redrive(resend, id, shard, redriveCost-1)
					require.True(t, err == ErrCarrierUnderfunded)
					require.Zero(t, left)
					require.Equal(t, &vmcommon.VMOutput{}, resend)
					checkSource()
					left, err = admin.Redrive(resend, id, shard, redriveCost)
					require.NoError(t, err)
					require.Zero(t, left)
					redriven := sp232Transfers(resend)
					require.Len(t, redriven, 1)
					original := originals[shard]
					want := original
					want.Index = 0
					require.Equal(t, want, redriven[0])
					require.Equal(t, leg, redriven[0].GasLimit)
					env := fixture.envelope(original)
					require.Equal(t, id, env.effectID)
					require.Equal(t, shard, env.targetShard)
					envelope := sp232Frame(fixture.domain, env)
					stored, err := admin.Leg(id, shard)
					require.NoError(t, err)
					require.Equal(t, envelope, stored)
					readDelivery := sp279AdminDeliveryArchive(t, filepath.Join(base, "delivery", strconv.Itoa(int(shard))),
						map[string]vmcommon.OutputTransfer{"original": original, "redrive": redriven[0]})
					wantFunding.Redrives++
					next, err := meta.Commit()
					require.NoError(t, err)
					require.NotEqual(t, committed, next)
					committed = bytes.Clone(next)
					reopenSource()

					path := filepath.Join(base, "shard", strconv.Itoa(int(shard)))
					local, closeLocal := qualConvergenceDiskOpen(t, path, balanced)
					protected, err := newProtectedState(local)
					require.NoError(t, err)
					require.NoError(t, protected.provisionGenesis())
					const ordinaryKey = "fixture/SP279/admin/unrelated"
					ordinaryValue := []byte("unrelated native record")
					qualRecordPut(t, local, []byte(ordinaryKey), ordinaryValue)
					_, err = local.Commit()
					require.NoError(t, err)
					s := sp279AdminDiskShard(t, local, shard)
					_, err = s.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{
						VMInput: vmcommon.VMInput{CallerAddr: core.ESDTSCAddress, CallValue: big.NewInt(0), CallType: vmData.AsynchronousCall,
							Arguments: [][]byte{request.TokenID, make([]byte, 8), make([]byte, 8)}},
						RecipientAddr: registryDeltaSystemAddress(shard), Function: RegistryDeltaFunctionName})
					require.NoError(t, err)
					root := s.commit()
					reopenLocal := func() {
						t.Helper()
						closeLocal()
						local, closeLocal = qualConvergenceDiskOpen(t, path, balanced)
						require.NoError(t, local.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
						s = sp279AdminDiskShard(t, local, shard)
						require.Equal(t, root, s.root())
						require.Zero(t, local.JournalLen())
					}
					reopenLocal()
					key := append([]byte(adminTokenKeyPrefix), request.TokenID...)
					require.Empty(t, qualRegistryValue(t, local, string(key)))
					appliedKey, value, err := s.function.AppliedLeg(id)
					require.True(t, err == ErrInvalidAdminEffect)
					require.Nil(t, appliedKey)
					require.Nil(t, value)
					require.Equal(t, root, s.root())
					require.Zero(t, local.JournalLen())

					checkApplied := func() {
						t.Helper()
						held, err := s.registry.ClassifyToken(request.TokenID)
						require.NoError(t, err)
						require.True(t, held)
						require.Equal(t, []byte{2, 0}, qualRegistryValue(t, local, string(key)))
						require.Equal(t, ordinaryValue, qualRegistryValue(t, local, ordinaryKey))
						k, v, err := s.function.AppliedLeg(id)
						require.NoError(t, err)
						digest := w.hasher.Compute(string(qualRecordFrame([]byte("DRWA/ADMIN/APPLIED_ID/candidate1"), fixture.domain, id, env.legID)))
						require.Equal(t, append([]byte(adminAppliedPrefix), digest...), k)
						require.Equal(t, envelope, v)
						require.Equal(t, envelope, qualRegistryValue(t, local, string(k)))
					}
					deliver := func(name string) {
						t.Helper()
						delivery := readDelivery(name)
						answer, err := s.deliver(delivery)
						require.NoError(t, err)
						require.NotNil(t, answer)
						require.Equal(t, vmcommon.Ok, answer.ReturnCode)
						require.Equal(t, max(price.Success, price.Refund), answer.GasRemaining)
						require.Equal(t, [][]byte{[]byte(AdminEffectFunctionName), id, env.legID}, answer.ReturnData)
						require.Empty(t, answer.OutputAccounts)
						require.Empty(t, answer.DeletedAccounts)
						require.Empty(t, answer.TouchedAccounts)
						checkApplied()
					}
					first, late := "redrive", "original"
					if originalFirst {
						first, late = "original", "redrive"
					}
					deliver(first)
					require.Positive(t, local.JournalLen())
					next = s.commit()
					require.NotEqual(t, root, next)
					root = bytes.Clone(next)
					reopenLocal()
					checkApplied()
					for _, name := range []string{late, "redrive"} {
						deliver(name)
						require.Equal(t, root, s.root())
						require.Zero(t, local.JournalLen())
					}
					closeLocal()

					// No authenticated result supplied by the local fixture.
					// Source still holds its open set and all completion funds.
					reopenSource()
					progress, err := admin.Acknowledge(id, shard, nil, price.Completion)
					require.True(t, err == ErrRegistrationAckUnavailable)
					require.Equal(t, AdminEffectProgress{}, progress)
					checkSource()
				}
				require.EqualValues(t, 3, wantFunding.Redrives)
				checkSource()
				closeMeta()
			})
		}
	}
}
