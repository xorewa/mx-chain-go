package drwa

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

const (
	sp279AbruptRetained = "ABCDEFGHIJ-0a1b2c"
	sp279AbruptPending  = "OTHER-abcdef"
	sp279AbruptOrdinary = "fixture/SP279/ordinary"
	sp279AbruptShards   = uint32(3)
	sp279AbruptChild    = "DRWA_QUAL_SP279_PRECOMMIT_CHILD"
	sp279AbruptExit     = 73
	sp279AbruptMarker   = "SP279: exact prepared state and contained output verified before process exit"
)

type sp279AbruptOwner struct {
	w        *sp279World
	reg      *RegistryRegistration
	boundary *RollbackContainment
	price    CarrierPrice
	total    uint64
}

func sp279AbruptBind(t *testing.T, store *qualNativeStore) sp279AbruptOwner {
	t.Helper()
	prices, raw, ordinary := r41SP279MeasuredPrices(t)
	provider, _ := r41SP279NativeMeasuredNotifier(t, prices, raw, ordinary)
	w := &sp279World{t: t, store: store, hasher: blake2b.NewBlake2b(),
		block:  &sp223Block{epoch: 10, hash: []byte("block"), header: []byte("header")},
		limits: sp223Ample(), prices: provider}
	w.build()
	reg, boundary, err := NewRegistryRegistration(store,
		&testscommon.ShardsCoordinatorMock{NoShards: sp279AbruptShards, CurrentShard: core.MetachainShardId}, 8)
	require.NoError(t, err)
	require.NoError(t, reg.SetCarrierFunding(w.funding))
	price := prices[RegistryDeltaCarrierClass]
	total := price.Source + uint64(sp279AbruptShards)*(price.Destination+price.Completion)
	require.Positive(t, total)
	return sp279AbruptOwner{w: w, reg: reg, boundary: boundary, price: price, total: total}
}

func (a sp279AbruptOwner) checkState(t *testing.T, pending bool) {
	t.Helper()
	s := a.w.store
	account, err := s.GetExistingAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	u := account.(state.UserAccountHandler)
	want := &CarrierFundingState{
		Identity: a.w.funding.priceIdentity(RegistryDeltaCarrierClass, a.price),
		Price:    a.price, Legs: sp279AbruptShards, Phase: CarrierOpen, Outcomes: make([]byte, 32),
	}
	require.NotEmpty(t, want.Identity)
	for ordinal, token := range []string{sp279AbruptRetained, sp279AbruptPending} {
		funding, err := a.w.funding.Read(RegistryDeltaCarrierClass, registryDeltaEffect([]byte(token), uint64(ordinal)))
		require.NoError(t, err)
		member := qualRegistryValue(t, s, registryMemberKeyPrefix+token)
		entry := qualRegistryValue(t, s, string(registryEntryKey(uint64(ordinal))))
		native, _, err := u.RetrieveValue([]byte(token))
		require.NoError(t, err)
		if ordinal == 1 && !pending {
			require.Nil(t, funding)
			require.Empty(t, member)
			require.Empty(t, entry)
			require.Empty(t, native)
			continue
		}
		require.Equal(t, want, funding)
		require.Equal(t, []byte{1}, member)
		require.Equal(t, []byte(token), entry)
		require.Equal(t, []byte("native-token-record"), native)
	}
	count := uint64(1)
	if pending {
		count++
	}
	require.Equal(t, binary.BigEndian.AppendUint64(nil, count), qualRegistryValue(t, s, registryCountKey))
	require.Equal(t, []byte("ordinary-record-preserved"), qualRegistryValue(t, s, sp279AbruptOrdinary))
}

func (a sp279AbruptOwner) checkOutput(t *testing.T, output *vmcommon.VMOutput, token string, ordinal uint64) {
	t.Helper()
	require.NotNil(t, output)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Zero(t, output.GasRemaining)
	deltas := sp279Deltas(t, output)
	require.Len(t, deltas, int(sp279AbruptShards))
	member := binary.BigEndian.AppendUint64([]byte(token), ordinal)
	for shard := uint32(0); shard < sp279AbruptShards; shard++ {
		delta, present := deltas[shard]
		require.True(t, present)
		require.Equal(t, a.price.Destination+a.price.Completion, delta.GasLimit)
		require.Equal(t, vmData.AsynchronousCall, delta.CallType)
		require.Equal(t, core.ESDTSCAddress, delta.SenderAddress)
		delivery := append(bytes.Clone(member), byte(shard))
		require.Equal(t, []byte("@"+hex.EncodeToString(delivery)+"@"+hex.EncodeToString(member)), delta.AsyncData)
		require.Equal(t, []byte(RegistryDeltaFunctionName+"@"+hex.EncodeToString([]byte(token))+"@"+hex.EncodeToString(member[len(token):])+"@"+hex.EncodeToString(binary.BigEndian.AppendUint64(nil, a.price.Destination))), delta.Data)
		require.NotNil(t, delta.Value)
		require.Zero(t, delta.Value.Sign())
	}
}

func (a sp279AbruptOwner) commit(t *testing.T, token string, ordinal uint64) []byte {
	t.Helper()
	roots, outputs, err := a.boundary.Commit()
	require.NoError(t, err)
	require.Len(t, roots, 1)
	require.Len(t, outputs, 1)
	require.NotEmpty(t, roots[0])
	a.checkOutput(t, outputs[0], token, ordinal)
	require.Equal(t, roots[0], a.w.root())
	require.Zero(t, a.w.store.JournalLen())
	return bytes.Clone(roots[0])
}

// AM-002/004/005: actually lose the uncommitted source process. The child
// exits intentionally without Go cleanup; it never touches a live service.
// The test selects the retained committed root, so this does not assert
// canonical recovery, fsync/power-loss durability or authentic funding.
func TestQualDefectsSP279AbruptPrecommitPersistence(t *testing.T) {
	if os.Getenv(sp279AbruptChild) == "1" {
		path := os.Getenv("DRWA_QUAL_SP279_PRECOMMIT_PATH")
		require.NotEmpty(t, path)
		base, err := hex.DecodeString(os.Getenv("DRWA_QUAL_SP279_PRECOMMIT_ROOT"))
		require.NoError(t, err)
		require.NotEmpty(t, base)
		balanced, err := strconv.ParseBool(os.Getenv("DRWA_QUAL_SP279_PRECOMMIT_BALANCED"))
		require.NoError(t, err)
		// The parent has already closed its owner. No child Close, Abort
		// or Commit follows this successful preparation.
		store, _ := qualConvergenceDiskOpen(t, path, balanced)
		require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(base)))
		a := sp279AbruptBind(t, store)
		require.Equal(t, base, a.w.root())
		require.Zero(t, store.JournalLen())
		a.checkState(t, false)
		require.NoError(t, a.reg.RegisterToken(sp279Creator(sp279AbruptPending, a.total)))
		require.NotEqual(t, base, a.w.root())
		require.Positive(t, store.JournalLen())
		a.checkState(t, true)
		require.Len(t, a.boundary.outputs, 1)
		a.checkOutput(t, a.boundary.outputs[0], sp279AbruptPending, 1)
		fmt.Println(sp279AbruptMarker)
		os.Exit(sp279AbruptExit)
	}

	for _, balanced := range []bool{false, true} {
		t.Run("balanced="+strconv.FormatBool(balanced), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "meta")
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
			qualRecordPut(t, store, []byte(sp279AbruptOrdinary), []byte("ordinary-record-preserved"))
			_, err = store.Commit()
			require.NoError(t, err)
			a := sp279AbruptBind(t, store)
			require.NoError(t, a.reg.RegisterToken(sp279Creator(sp279AbruptRetained, a.total)))
			base := a.commit(t, sp279AbruptRetained, 0)
			a.checkState(t, false)
			closeStore()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestQualDefectsSP279AbruptPrecommitPersistence$", "-test.count=1")
			cmd.Env = append(os.Environ(),
				sp279AbruptChild+"=1",
				"DRWA_QUAL_SP279_PRECOMMIT_PATH="+path,
				"DRWA_QUAL_SP279_PRECOMMIT_ROOT="+hex.EncodeToString(base),
				"DRWA_QUAL_SP279_PRECOMMIT_BALANCED="+strconv.FormatBool(balanced),
				"TMPDIR="+dir)
			report, err := cmd.CombinedOutput()
			require.NoError(t, ctx.Err())
			var ended *exec.ExitError
			require.ErrorAs(t, err, &ended, "%s", report)
			require.Equal(t, sp279AbruptExit, ended.ExitCode(), "%s", report)
			require.Equal(t, 1, bytes.Count(report, []byte(sp279AbruptMarker)), "%s", report)
			require.NotContains(t, string(report), "WARNING: DATA RACE")
			t.Log(sp279AbruptMarker)

			store, closeStore = qualConvergenceDiskOpen(t, path, balanced)
			require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(base)))
			a = sp279AbruptBind(t, store)
			require.Equal(t, base, a.w.root())
			require.Zero(t, store.JournalLen())
			a.checkState(t, false)
			require.Empty(t, a.boundary.outputs)

			err = a.reg.RegisterToken(sp279Creator(sp279AbruptPending, a.total-1))
			require.True(t, err == ErrCarrierUnderfunded, "got %v", err)
			require.Equal(t, base, a.w.root())
			require.Zero(t, store.JournalLen())
			require.Empty(t, a.boundary.outputs)
			a.checkState(t, false)

			require.NoError(t, a.reg.RegisterToken(sp279Creator(sp279AbruptPending, a.total)))
			committed := a.commit(t, sp279AbruptPending, 1)
			require.NotEqual(t, base, committed)
			a.checkState(t, true)
			closeStore()

			store, closeStore = qualConvergenceDiskOpen(t, path, balanced)
			require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(committed)))
			a = sp279AbruptBind(t, store)
			require.Equal(t, committed, a.w.root())
			require.Zero(t, store.JournalLen())
			require.Empty(t, a.boundary.outputs)
			a.checkState(t, true)
			closeStore()
		})
	}
}
