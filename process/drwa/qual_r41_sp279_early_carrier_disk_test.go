package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-79, Plan L501: qualify only the available early native components and
// persistence. The VMOutput -> callback conversion below is test-scoped at
// the existing AcknowledgeRegistryDelta interface, not a canonical return
// producer or continuation qualification (owner entry 251).
func TestQualR41SP279MeasuredRegistryCarrierSurvivesDiskReopenAtEachPhase(t *testing.T) {
	prices, raw, ordinary := r41SP279MeasuredPrices(t)
	provider, upgrade := r41SP279NativeMeasuredNotifier(t, prices, raw, ordinary)
	const token, shards = "ABCDEFGHIJ-0a1b2c", uint32(3)
	price := prices[RegistryDeltaCarrierClass]
	legGas := price.Destination + price.Completion
	total := price.Source + uint64(shards)*legGas
	base := t.TempDir()
	metaPath := filepath.Join(base, "meta")
	meta, closeMeta := qualConvergenceDiskOpen(t, metaPath, false)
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
	_, outputs, err := boundary.Commit()
	require.NoError(t, err)
	require.Len(t, outputs, 1)
	require.Zero(t, outputs[0].GasRemaining)
	deltas := sp279Deltas(t, outputs[0])
	require.Len(t, deltas, int(shards))
	member := registryDeltaEffect([]byte(token), 0)
	initial, err := w.funding.Read(RegistryDeltaCarrierClass, member)
	require.NoError(t, err)
	require.Equal(t, CarrierOpen, initial.Phase)
	require.Equal(t, price, initial.Price)

	// Recreate the account database, trie cache, funding owner and price
	// owner from persisted state and the current native schedule.
	reopen := func() {
		t.Helper()
		root, err := meta.Commit()
		require.NoError(t, err)
		closeMeta()
		meta, closeMeta = qualConvergenceDiskOpen(t, metaPath, false)
		require.NoError(t, meta.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		w.store = meta
		w.prices, err = NewGasScheduleCarrierPricing(provider.schedule)
		require.NoError(t, err)
		w.build()
		require.Equal(t, root, w.root())
		require.Zero(t, meta.JournalLen())
	}
	upgrade()
	w.block.epoch = 11
	reopen()
	_, err = w.funding.Quote(RegistryDeltaCarrierClass, shards)
	require.ErrorIs(t, err, ErrCarrierFunding)
	require.Equal(t, initial, w.state(RegistryDeltaCarrierClass, string(member)))
	// Source member and charge record survive together.
	require.Equal(t, []byte{1}, qualRegistryValue(t, meta, registryMemberKeyPrefix+token))
	require.Equal(t, binary.BigEndian.AppendUint64(nil, 1), qualRegistryValue(t, meta, registryCountKey))

	// Redrive before its leg's outcome, at the retained (not current) price.
	redriven := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
	left, err := w.funding.RedriveRegistryDelta(redriven, []byte(token), 0, 1, shards, price.Source+legGas)
	require.NoError(t, err)
	require.Zero(t, left)
	resend := sp279Deltas(t, redriven)[1]
	first := deltas[1]
	require.Equal(t, first.Data, resend.Data)
	require.Equal(t, first.AsyncData, resend.AsyncData)
	require.Equal(t, first.GasLimit, resend.GasLimit)
	reopen()
	require.Equal(t, uint64(1), w.state(RegistryDeltaCarrierClass, string(member)).Redrives)

	// Apply the actual emitted source data using the native destination
	// builtin, reopen that shard, and compare its replay with the first
	// answer. This checks no producer beyond the established local input.
	applied := map[uint32]bool{}
	for _, shard := range []uint32{1, 0, 2} {
		path := filepath.Join(base, "shard", strconv.FormatUint(uint64(shard), 10))
		local, closeLocal := qualConvergenceDiskOpen(t, path, false)
		protected, err := newProtectedState(local)
		require.NoError(t, err)
		require.NoError(t, protected.provisionGenesis())
		_, err = local.Commit()
		require.NoError(t, err)
		registry, err := NewShardRegistry(local, shard)
		require.NoError(t, err)
		require.NoError(t, registry.BeginExecution())
		delta := deltas[shard]
		require.Equal(t, legGas, delta.GasLimit)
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
		require.Equal(t, vmcommon.Ok, answer.ReturnCode)
		require.Equal(t, price.Completion, answer.GasRemaining)
		require.Equal(t, [][]byte{[]byte(token), make([]byte, 8)}, answer.ReturnData)
		localRoot, err := local.Commit()
		require.NoError(t, err)
		closeLocal()
		local, closeLocal = qualConvergenceDiskOpen(t, path, false)
		require.NoError(t, local.RecreateTrie(holders.NewDefaultRootHashesHolder(localRoot)))
		registry, err = NewShardRegistry(local, shard)
		require.NoError(t, err)
		require.NoError(t, registry.BeginExecution())
		held, err := registry.ClassifyToken([]byte(token))
		require.NoError(t, err)
		require.True(t, held)
		replay, err := registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, input)
		require.NoError(t, err)
		require.Equal(t, answer, replay)
		require.Zero(t, local.JournalLen())
		localAfter, err := local.RootHash()
		require.NoError(t, err)
		require.Equal(t, localRoot, localAfter)
		closeLocal()

		// Existing funded acknowledgment consumer; synthetic transport of
		// the observed native builtin return, not a network callback.
		callback := sp279Callback(token, 0, shard, answer.GasRemaining)
		callback.Arguments = append([][]byte{{byte(answer.ReturnCode)}}, answer.ReturnData...)
		ack, result, err := w.funding.AcknowledgeRegistryDelta(callback, shards)
		require.NoError(t, err)
		require.Equal(t, &RegistryAcknowledgment{Shard: shard, TokenID: []byte(token), Ordinal: 0}, ack)
		applied[shard] = true
		terminal := len(applied) == int(shards)
		require.Equal(t, CarrierOutcomeResult{Applied: true, Terminal: terminal, Completion: price.Completion}, result)
		reopen()
		retained := w.state(RegistryDeltaCarrierClass, string(member))
		require.Equal(t, initial.Identity, retained.Identity)
		require.Equal(t, initial.Price, retained.Price)
		require.Equal(t, uint64(1), retained.Redrives)
		for i := uint32(0); i < shards; i++ {
			require.Equal(t, applied[i], retained.HasOutcome(i))
		}
		if terminal {
			require.Equal(t, CarrierTerminal, retained.Phase)
		} else {
			require.Equal(t, CarrierOutcome, retained.Phase)
		}
		committed := bytes.Clone(w.root())
		_, replayResult, err := w.funding.AcknowledgeRegistryDelta(callback, shards)
		require.NoError(t, err)
		require.Equal(t, CarrierOutcomeResult{Terminal: terminal, Remaining: price.Completion}, replayResult)
		require.Equal(t, committed, w.root())
		require.Zero(t, meta.JournalLen())
	}
}
