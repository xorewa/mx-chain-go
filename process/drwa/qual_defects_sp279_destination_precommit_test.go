package drwa

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

const (
	sp279DestExitChild     = "DRWA_QUAL_SP279_DEST_PRECOMMIT_CHILD"
	sp279DestExitCode      = 75
	sp279DestExitMarker    = "SP279 destination: exact dirty native state and local result before process exit"
	sp279DestOrdinary      = "fixture/SP279/destination/precommit/unrelated"
	sp279DestRegistryToken = "ABCDEFGHIJ-0a1b2c"
)

// Local test archive only: the actual source output and selected destination
// fixture root, not a production result or authenticated transport.
type sp279DestExitCase struct {
	Admin, Balanced                        bool
	Shard                                  uint32
	Root, Token, EffectID, LegID, Envelope []byte
	Price                                  CarrierPrice
	Transfer                               vmcommon.OutputTransfer
}

func sp279DestExitRead(t *testing.T, dir string) (sp279DestExitCase, []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "fixture-delivery.json"))
	require.NoError(t, err)
	var c sp279DestExitCase
	require.NoError(t, json.Unmarshal(raw, &c))
	require.NotEmpty(t, c.Root)
	require.Less(t, c.Shard, uint32(3))
	return c, raw
}

type sp279DestExitOwner struct {
	t        *testing.T
	c        sp279DestExitCase
	store    *qualNativeStore
	registry *ShardRegistry
	admin    *AdminEffectFunction
	builtin  vmcommon.BuiltinFunction
}

func sp279DestExitBind(t *testing.T, store *qualNativeStore, c sp279DestExitCase) sp279DestExitOwner {
	t.Helper()
	r, err := NewShardRegistry(store, c.Shard)
	require.NoError(t, err)
	require.NoError(t, r.BeginExecution())
	a := sp279DestExitOwner{t: t, c: c, store: store, registry: r, builtin: r.DeltaFunction()}
	if c.Admin {
		coord, err := sharding.NewMultiShardCoordinator(3, c.Shard)
		require.NoError(t, err)
		creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(routeBuiltinArgs(store, coord, sp232Holder(c.Shard, 7)))
		require.NoError(t, err)
		require.NoError(t, creator.CreateBuiltInFunctionContainer())
		container := creator.BuiltInFunctionContainer()
		require.NoError(t, container.Add(RegistryDeltaFunctionName, r.DeltaFunction()))
		a.admin, err = NewAdminEffectFunction(ArgsAdminEffectFunction{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{},
			Hasher: blake2b.NewBlake2b(), Classifier: r, BuiltIns: container, Shard: c.Shard,
			ShardOf: coord.ComputeId, Domain: func() []byte { return sp232Domain }, RecordBytes: 4096})
		require.NoError(t, err)
		// Existing SP2-32 qualification binding, not an authority observation.
		require.NoError(t, a.admin.SetBindingSource(&sp232Binding{held: map[string]struct{}{sp232Context("CURRENT_CEB", 2, nil, nil, nil): {}}}))
		require.NoError(t, container.Add(AdminEffectFunctionName, a.admin))
		a.builtin, err = container.Get(AdminEffectFunctionName)
		require.NoError(t, err)
	}
	return a
}

func (a sp279DestExitOwner) root() []byte {
	a.t.Helper()
	root, err := a.store.RootHash()
	require.NoError(a.t, err)
	return bytes.Clone(root)
}

func (a sp279DestExitOwner) commit() []byte {
	a.t.Helper()
	root, err := a.store.Commit()
	require.NoError(a.t, err)
	require.NoError(a.t, a.registry.Committed())
	require.Equal(a.t, root, a.root())
	require.Zero(a.t, a.store.JournalLen())
	return bytes.Clone(root)
}

func (a sp279DestExitOwner) check(applied bool) {
	a.t.Helper()
	t, c := a.t, a.c
	held, err := a.registry.ClassifyToken(c.Token)
	require.NoError(t, err)
	require.Equal(t, c.Admin || applied, held)
	count := uint64(0)
	if c.Admin || applied {
		count = 1
		require.Equal(t, []byte{1}, qualRegistryValue(t, a.store, string(shardMemberKey(c.Token))))
		require.Equal(t, c.Token, qualRegistryValue(t, a.store, string(localMembershipEntryKey(0))))
	} else {
		require.Empty(t, qualRegistryValue(t, a.store, string(shardMemberKey(c.Token))))
		require.Empty(t, qualRegistryValue(t, a.store, string(localMembershipEntryKey(0))))
	}
	require.Equal(t, binary.BigEndian.AppendUint64(nil, count), qualRegistryValue(t, a.store, localMembershipCountKey))
	require.Equal(t, []byte("ordinary native bytes"), qualRegistryValue(t, a.store, sp279DestOrdinary))
	if !c.Admin {
		return
	}
	property := qualRegistryValue(t, a.store, string(append([]byte(adminTokenKeyPrefix), c.Token...)))
	key, value, err := a.admin.AppliedLeg(c.EffectID)
	digest := blake2b.NewBlake2b().Compute(string(qualRecordFrame([]byte("DRWA/ADMIN/APPLIED_ID/candidate1"), sp232Domain, c.EffectID, c.LegID)))
	expectedKey := append([]byte(adminAppliedPrefix), digest...)
	if applied {
		require.NoError(t, err)
		require.Equal(t, []byte{2, 0}, property)
		require.Equal(t, expectedKey, key)
		require.Equal(t, c.Envelope, value)
		require.Equal(t, c.Envelope, qualRegistryValue(t, a.store, string(expectedKey)))
	} else {
		require.True(t, err == ErrInvalidAdminEffect)
		require.Nil(t, key)
		require.Nil(t, value)
		require.Empty(t, property)
		require.Empty(t, qualRegistryValue(t, a.store, string(expectedKey)))
	}
}

func (a sp279DestExitOwner) deliver() {
	a.t.Helper()
	t, c := a.t, a.c
	input := sp232Input(t, registryDeltaSystemAddress(c.Shard), c.Transfer, "leg result hash")
	answer, err := a.builtin.ProcessBuiltinFunction(nil, nil, input)
	require.NoError(t, err)
	require.NotNil(t, answer)
	if c.Admin {
		require.Equal(t, AdminEffectFunctionName, input.Function)
		require.Equal(t, [][]byte{c.Envelope}, input.Arguments)
		require.Equal(t, vmcommon.Ok, answer.ReturnCode)
		require.Equal(t, max(c.Price.Success, c.Price.Refund), answer.GasRemaining)
		require.Equal(t, [][]byte{[]byte(AdminEffectFunctionName), c.EffectID, c.LegID}, answer.ReturnData)
		require.Empty(t, answer.OutputAccounts)
		require.Empty(t, answer.DeletedAccounts)
		require.Empty(t, answer.TouchedAccounts)
	} else {
		require.Equal(t, RegistryDeltaFunctionName, input.Function)
		require.Equal(t, [][]byte{c.Token, make([]byte, 8), binary.BigEndian.AppendUint64(nil, c.Price.Destination)}, input.Arguments)
		require.Equal(t, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: c.Price.Completion,
			ReturnData: [][]byte{c.Token, make([]byte, 8)}}, answer)
	}
	a.check(true)
}

// Produce legitimate existing component-fixture output, commit the source
// and return a check that its exact open state does not change during any
// local destination interruption or retry. Never present a synthetic return.
func sp279DestExitSource(t *testing.T, admin bool) ([]sp279DestExitCase, func()) {
	t.Helper()
	prices, _, _ := r41SP279MeasuredPrices(t)
	w := sp279World_(t, sp223Ample(), prices)
	class := RegistryDeltaCarrierClass
	token := []byte(sp279DestRegistryToken)
	var id []byte
	var transfers []vmcommon.OutputTransfer
	var check func()
	cases := make([]sp279DestExitCase, 3)
	if admin {
		class = AdminEffectCarrierClass
		fixture := sp232New(t)
		request := fixture.limited()
		token = request.TokenID
		owner, err := NewAdminEffects(ArgsAdminEffects{Accounts: w.store, Marshaller: &marshal.GogoProtoMarshalizer{},
			Hasher: w.hasher, Domain: func() []byte { return sp232Domain }, Funding: w.funding, Block: w.block,
			Evidence: &registrationAckNoEvidence{}, Limits: w.limits, RecordBytes: 4096, Shards: 3})
		require.NoError(t, err)
		open, err := NewOpenEffects(ArgsOpenEffects{Accounts: w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.hasher, RecordBytes: 4096})
		require.NoError(t, err)
		require.NoError(t, owner.SetOpenEffects(open))
		require.NoError(t, open.Initialize(token))
		_, err = w.store.Commit()
		require.NoError(t, err)
		price := prices[class]
		out := &vmcommon.VMOutput{}
		var left uint64
		id, left, err = owner.Open(out, request, price.Source+3*(price.Destination+max(price.Success, price.Refund)))
		require.NoError(t, err)
		require.Zero(t, left)
		transfers = sp232Transfers(out)
		require.Len(t, transfers, 3)
		held, err := owner.Read(id)
		require.NoError(t, err)
		require.NotNil(t, held)
		require.Equal(t, id, held.EffectID)
		require.Equal(t, token, held.TokenID)
		require.Equal(t, []byte{0}, held.Acknowledged)
		require.EqualValues(t, 3, held.Legs)
		for shard, delivery := range transfers {
			e := fixture.envelope(delivery)
			require.Equal(t, uint32(shard), e.targetShard)
			require.Equal(t, id, e.effectID)
			cases[shard].LegID = bytes.Clone(e.legID)
			cases[shard].Envelope = sp232Frame(sp232Domain, e)
			require.Equal(t, price.Destination+max(price.Success, price.Refund), delivery.GasLimit)
		}
		_, err = w.store.Commit()
		require.NoError(t, err)
		check = func() {
			t.Helper()
			got, err := owner.Read(id)
			require.NoError(t, err)
			require.Equal(t, held, got)
			count, root, err := open.Read(token)
			require.NoError(t, err)
			require.EqualValues(t, 1, count)
			require.Nil(t, root)
			for shard, c := range cases {
				envelope, err := owner.Leg(id, uint32(shard))
				require.NoError(t, err)
				require.Equal(t, c.Envelope, envelope)
			}
		}
	} else {
		reg, boundary, err := NewRegistryRegistration(w.store, &testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: core.MetachainShardId}, 8)
		require.NoError(t, err)
		require.NoError(t, reg.SetCarrierFunding(w.funding))
		price := prices[class]
		require.NoError(t, reg.RegisterToken(sp279Creator(string(token), price.Source+3*(price.Destination+price.Completion))))
		roots, outputs, err := boundary.Commit()
		require.NoError(t, err)
		require.Len(t, roots, 1)
		require.Len(t, outputs, 1)
		require.Zero(t, outputs[0].GasRemaining)
		deltas := sp279Deltas(t, outputs[0])
		require.Len(t, deltas, 3)
		for shard := uint32(0); shard < 3; shard++ {
			delta, present := deltas[shard]
			require.True(t, present)
			require.Equal(t, price.Destination+price.Completion, delta.GasLimit)
			transfers = append(transfers, delta)
		}
		id = registryDeltaEffect(token, 0)
		check = func() {
			t.Helper()
			require.Equal(t, []byte{1}, qualRegistryValue(t, w.store, registryMemberKeyPrefix+string(token)))
			require.Equal(t, token, qualRegistryValue(t, w.store, string(registryEntryKey(0))))
			require.Equal(t, binary.BigEndian.AppendUint64(nil, 1), qualRegistryValue(t, w.store, registryCountKey))
		}
	}
	root := w.root()
	initial := w.state(class, string(id))
	require.NotNil(t, initial)
	require.NotEmpty(t, initial.Identity)
	want := &CarrierFundingState{Identity: bytes.Clone(initial.Identity), Price: prices[class], Legs: 3, Phase: CarrierOpen, Outcomes: make([]byte, 32)}
	for shard := range cases {
		cases[shard].Admin = admin
		cases[shard].Shard = uint32(shard)
		cases[shard].Token = bytes.Clone(token)
		cases[shard].EffectID = bytes.Clone(id)
		cases[shard].Price = prices[class]
		cases[shard].Transfer = transfers[shard]
	}
	return cases, func() {
		t.Helper()
		require.Equal(t, root, w.root())
		require.Zero(t, w.store.JournalLen())
		require.Equal(t, want, w.state(class, string(id)))
		check()
	}
}

// Actual test-process exit after local mutation but before commit or export.
// This is not a claim of canonical root selection or production transport.
func TestQualDefectsSP279DestinationPrecommitProcessExit(t *testing.T) {
	if os.Getenv(sp279DestExitChild) == "1" {
		dir := os.Getenv("DRWA_QUAL_SP279_DEST_PRECOMMIT_DIR")
		require.NotEmpty(t, dir)
		c, _ := sp279DestExitRead(t, dir)
		store, _ := qualConvergenceDiskOpen(t, filepath.Join(dir, "accounts"), c.Balanced)
		require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(c.Root)))
		a := sp279DestExitBind(t, store, c)
		require.Equal(t, c.Root, a.root())
		require.Zero(t, store.JournalLen())
		a.check(false)
		a.deliver()
		require.NotEqual(t, c.Root, a.root())
		require.Positive(t, store.JournalLen())
		fmt.Println(sp279DestExitMarker)
		os.Exit(sp279DestExitCode)
	}
	for _, admin := range []bool{false, true} {
		for _, balanced := range []bool{false, true} {
			t.Run("admin="+strconv.FormatBool(admin)+"/balanced="+strconv.FormatBool(balanced), func(t *testing.T) {
				cases, checkSource := sp279DestExitSource(t, admin)
				checkSource()
				for _, c := range cases {
					c.Balanced = balanced
					dir := t.TempDir()
					path := filepath.Join(dir, "accounts")
					store, closeStore := qualConvergenceDiskOpen(t, path, balanced)
					protected, err := newProtectedState(store)
					require.NoError(t, err)
					require.NoError(t, protected.provisionGenesis())
					qualRecordPut(t, store, []byte(sp279DestOrdinary), []byte("ordinary native bytes"))
					_, err = store.Commit()
					require.NoError(t, err)
					a := sp279DestExitBind(t, store, c)
					if admin {
						// Existing classified-token destination fixture; no
						// new source or authority is represented by this seed.
						delta := sp222Delta(string(c.Token), 0)
						delta.RecipientAddr = registryDeltaSystemAddress(c.Shard)
						_, err = a.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, delta)
						require.NoError(t, err)
					}
					c.Root = a.commit()
					a.check(false)
					closeStore()
					raw, err := json.Marshal(c)
					require.NoError(t, err)
					require.NoError(t, os.WriteFile(filepath.Join(dir, "fixture-delivery.json"), raw, 0600))
					read := func() sp279DestExitCase {
						t.Helper()
						observed, observedBytes := sp279DestExitRead(t, dir)
						require.Equal(t, raw, observedBytes)
						require.Equal(t, c, observed)
						return observed
					}
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
					cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestQualDefectsSP279DestinationPrecommitProcessExit$", "-test.count=1")
					cmd.Env = append(os.Environ(), sp279DestExitChild+"=1", "DRWA_QUAL_SP279_DEST_PRECOMMIT_DIR="+dir, "TMPDIR="+dir)
					report, err := cmd.CombinedOutput()
					require.NoError(t, ctx.Err())
					cancel()
					var ended *exec.ExitError
					require.ErrorAs(t, err, &ended, "%s", report)
					require.Equal(t, sp279DestExitCode, ended.ExitCode(), "%s", report)
					require.Equal(t, 1, bytes.Count(report, []byte(sp279DestExitMarker)), "%s", report)
					require.NotContains(t, string(report), "WARNING: DATA RACE")
					t.Logf("%s shard=%d", sp279DestExitMarker, c.Shard)
					checkSource()

					store, closeStore = qualConvergenceDiskOpen(t, path, balanced)
					require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(c.Root)))
					a = sp279DestExitBind(t, store, read())
					require.Equal(t, c.Root, a.root())
					require.Zero(t, store.JournalLen())
					a.check(false)
					answer, err := a.builtin.ProcessBuiltinFunction(nil, nil, nil)
					if admin {
						require.True(t, err == ErrInvalidAdminEffect)
					} else {
						require.True(t, err == ErrInvalidRegistryDelta)
					}
					require.Nil(t, answer)
					require.Equal(t, c.Root, a.root())
					require.Zero(t, store.JournalLen())
					a.check(false)
					a.deliver()
					require.Positive(t, store.JournalLen())
					root := a.commit()
					require.NotEqual(t, c.Root, root)
					closeStore()

					store, closeStore = qualConvergenceDiskOpen(t, path, balanced)
					require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
					a = sp279DestExitBind(t, store, read())
					require.Equal(t, root, a.root())
					require.Zero(t, store.JournalLen())
					a.check(true)
					a.deliver()
					require.Equal(t, root, a.root())
					require.Zero(t, store.JournalLen())
					closeStore()
					checkSource()
				}
			})
		}
	}
}
