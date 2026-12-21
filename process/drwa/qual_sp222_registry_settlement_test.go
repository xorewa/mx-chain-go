package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The existing labelled synthetic SP2-22 proof oracle and SP2-38 synthetic
// retained carrier tariff supply inputs, not native network authority.
type registrySettlementWorld struct {
	*sp222Node
	registry *ShardRegistry
	pool     dataRetriever.PoolsHolder
}

func newRegistrySettlementWorld(t *testing.T, existingAccount bool) *registrySettlementWorld {
	w := &registrySettlementWorld{sp222Node: newSP222Node(t, 0, existingAccount), pool: pools.CreatePoolsHolder(1, 0)}
	t.Cleanup(func() { require.NoError(t, w.pool.Close()) })
	w.restart()
	return w
}

func (w *registrySettlementWorld) restart() {
	// Recreate the native AccountsDB over its retained committed root, not
	// merely the in-memory projection. The test header builder retains its
	// uncarried result list independently of the node's account store.
	previous := w.sp222Node
	w.sp222Node = previous.restart(previous.root())
	w.uncarried = append([]sp222Executed(nil), previous.uncarried...)
	w.imp.args.RecipientPools = w.pool
	w.imp.args.RecipientEvidenceBytes = 1 << 16
	var err error
	w.registry, err = NewShardRegistry(w.faults, 0)
	require.NoError(w.t, err)
	require.NoError(w.t, w.imp.BindRegistrySettlement(w.registry, 8))
	require.NoError(w.t, w.registry.BeginExecution())
}

func (w *registrySettlementWorld) beginRegistry(h data.HeaderHandler) {
	require.NoError(w.t, w.registry.BeginExecution())
	require.NoError(w.t, w.begin(h))
}

func (w *registrySettlementWorld) commitRegistry(h data.HeaderHandler) {
	w.commit(h)
	require.NoError(w.t, w.registry.Committed())
}

func (w *registrySettlementWorld) status(token string, known, applied bool) {
	w.t.Helper()
	actual, err := w.registry.ClassifyToken([]byte(token))
	require.NoError(w.t, err)
	require.Equal(w.t, known, actual)
	account, err := w.registry.systemAccount()
	require.NoError(w.t, err)
	if account == nil {
		require.False(w.t, applied)
	} else {
		marker, err := shardRegistryMarker(account, []byte(token))
		require.NoError(w.t, err)
		require.Equal(w.t, applied, marker)
	}
	require.Equal(w.t, applied, len(w.final(string(registryFinalKey([]byte(token))))) != 0)
}

// Build native SCR and miniblock bytes from the actual funded transfer. The
// proofed header is the test fixture's metachain carrying header.
func (w *registrySettlementWorld) delivery(token string, transfer vmcommon.OutputTransfer, twoDescendants bool, ordinals ...uint64) (data.HeaderHandler, *vmcommon.ContractCallInput) {
	w.t.Helper()
	ordinal := uint64(0)
	if len(ordinals) != 0 {
		require.Len(w.t, ordinals, 1)
		ordinal = ordinals[0]
	}
	in := sp238EDeltaWith(token, ordinal, sp238ERegistryDeltaPriced.Destination, transfer.GasLimit)
	require.Equal(w.t, registryDeltaData(in.Arguments[0], in.Arguments[1], sp238ERegistryDeltaPriced.Destination), transfer.Data)
	scr := &smartContractResult.SmartContractResult{Nonce: w.metaTip.Nonce, SndAddr: transfer.SenderAddress, RcvAddr: in.RecipientAddr, Value: big.NewInt(0), CallType: transfer.CallType, GasLimit: transfer.GasLimit, Data: append(append(bytes.Clone(transfer.Data), transfer.AsyncData...), '@')}
	b, hash := w.deliverySCR(scr, twoDescendants)
	in.CurrentTxHash = hash
	return b, in
}

// Bind the unchanged native SCR bytes to the carrying header in the synthetic
// proof fixture, rather than reconstructing the callback on the source.
func (w *registrySettlementWorld) deliverySCR(scr *smartContractResult.SmartContractResult, twoDescendants bool) (data.HeaderHandler, []byte) {
	w.t.Helper()
	raw, err := w.mar.Marshal(scr)
	require.NoError(w.t, err)
	hash := blake2b.NewBlake2b().Compute(string(raw))
	w.pool.UnsignedTransactions().AddData(hash, scr, scr.Size(), process.ShardCacherIdentifier(core.MetachainShardId, 0))
	mb := &block.MiniBlock{SenderShardID: core.MetachainShardId, ReceiverShardID: 0, Type: block.SmartContractResultBlock, TxHashes: [][]byte{hash}}
	raw, err = w.mar.Marshal(mb)
	require.NoError(w.t, err)
	mbHash := blake2b.NewBlake2b().Compute(string(raw))
	w.pool.MiniBlocks().Put(mbHash, mb, mb.Size())
	descriptor := block.MiniBlockHeader{Hash: mbHash, SenderShardID: core.MetachainShardId, ReceiverShardID: 0, Type: block.SmartContractResultBlock, TxCount: 1}
	w.meta(nil, nil)
	w.metaTip.ExecutionResults = []*block.MetaExecutionResult{{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{}}, MiniBlockHeaders: []block.MiniBlockHeader{descriptor}}}
	w.metaHsh = w.hold(w.metaTip)
	refs := [][]byte{bytes.Clone(w.metaHsh)}
	if twoDescendants {
		refs = append(refs, w.meta(nil, nil), w.meta(nil, nil))
	}
	b := w.next(false, refs...).(*block.HeaderV3)
	b.MiniBlockHeaders = []block.MiniBlockHeader{descriptor}
	return b, hash
}

func TestQualSP222RegistryPendingSettlementAndPaidRedrive(t *testing.T) {
	for _, early := range []bool{false, true} {
		name := "replica-before-dependency"
		if early {
			name = "dependency-before-replica"
		}
		t.Run(name, func(t *testing.T) {
			const token = "TOKEN-abcdef"
			const shards = uint32(3)
			meta := sp238ERegistryWith(t, sp238ERegistryDeltaPriced)
			price := sp238ERegistryDeltaPriced
			require.NoError(t, meta.registration.RegisterToken(sp279Creator(token, sp279Total(price, shards))))
			_, outputs, err := meta.boundary.Commit()
			require.NoError(t, err)
			transfer := sp279Deltas(t, outputs[0])[0]
			require.Equal(t, sp279Leg(price), transfer.GasLimit)
			member := string(registryDeltaEffect([]byte(token), 0))
			w := newRegistrySettlementWorld(t, true)
			b0, in := w.delivery(token, transfer, early)
			w.beginRegistry(b0)
			w.status(token, false, false)
			out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, out.ReturnCode)
			require.Empty(t, out.ReturnData)
			require.Equal(t, price.Success+price.Completion, out.GasRemaining)
			w.status(token, true, false)
			pending := w.value("pending", registryFinalKey([]byte(token)))
			require.NotEmpty(t, pending)
			fields, err := w.imp.records.codec.unframe(pending, 5)
			require.NoError(t, err)
			ordinal, nonce, mhash, err := w.registry.settlement.decodeBody(fields[3])
			require.NoError(t, err)
			require.Zero(t, ordinal)
			require.Equal(t, b0.(*block.HeaderV3).GetMetaBlockHashes()[0], mhash)
			require.Equal(t, w.src.headers[string(mhash)].GetNonce(), nonce)
			require.Equal(t, w.hash(b0), fields[4])
			require.Equal(t, in.CurrentTxHash, fields[3][16+len(mhash):])
			r17AssertRegistryRedriveReadFaults(t, w, in, false)
			duplicate, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
			require.NoError(t, err)
			require.Equal(t, out, duplicate)
			require.Equal(t, pending, w.value("pending", registryFinalKey([]byte(token))))
			// The native callback code receives no token/ordinal; even success status
			// alone cannot credit a leg. Actual ACK payer is the next paid redrive.
			callback := sp279Callback(token, 0, 0, out.GasRemaining)
			callback.Arguments = append(callback.Arguments[:1], out.ReturnData...)
			_, _, err = meta.funding.AcknowledgeRegistryDelta(callback, shards)
			require.ErrorIs(t, err, ErrInvalidRegistryAcknowledgment)
			require.False(t, meta.state(RegistryDeltaCarrierClass, member).HasOutcome(0))
			w.commitRegistry(b0)
			w.restart()
			// The registry retention reader reopens the exact native committed
			// account root. This is the existing synthetic native writer fixture,
			// not an independent production finality supplier.
			origin := w.hash(b0)
			readOrigins := func() registryRetentionOriginReader {
				w.imp.args.RecipientProofFlags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
				w.imp.args.RecipientProofTrieDepth = 5
				return w.registry.settlement.retentionOriginReader()
			}
			read := readOrigins()
			require.NotNil(t, read)
			retentionRoot, retentionJournal := w.root(), w.store.JournalLen()
			origins, err := read(retentionRoot)
			require.NoError(t, err)
			require.Equal(t, map[string]struct{}{string(origin): {}}, origins)
			lastUse := w.registry.settlement.retentionLastUseReader()
			require.NotNil(t, lastUse)
			finalOrigins, err := lastUse(retentionRoot)
			require.NoError(t, err)
			require.Empty(t, finalOrigins, "pending native registry member retains its source")
			require.Equal(t, retentionRoot, w.root())
			require.Equal(t, retentionJournal, w.store.JournalLen())
			bad, err := read([]byte("not an account root"))
			require.ErrorIs(t, err, ErrInvalidRegistryDelta)
			require.Nil(t, bad)
			require.Equal(t, retentionRoot, w.root())
			require.Equal(t, retentionJournal, w.store.JournalLen())
			bad, err = read(blake2b.NewBlake2b().Compute("unavailable selected account root"))
			// Round 57: a root this node's store does not hold is a missing
			// trie node, node-local, never the content refusal.
			require.Error(t, err)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			require.True(t, core.IsGetNodeFromDBError(err))
			require.NotErrorIs(t, err, ErrInvalidRegistryDelta)
			require.Nil(t, bad)
			require.Equal(t, retentionRoot, w.root())
			require.Equal(t, retentionJournal, w.store.JournalLen())
			cost := price.Source + sp279Leg(price)
			paid := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
			remaining, err := meta.funding.RedriveRegistryDelta(paid, []byte(token), 0, 0, shards, cost)
			require.NoError(t, err)
			require.Zero(t, remaining)
			beforeSettlement, retry := w.delivery(token, sp279Deltas(t, paid)[0], false)
			w.beginRegistry(beforeSettlement)
			notAck, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, retry)
			require.NoError(t, err)
			require.Empty(t, notAck.ReturnData)
			require.Equal(t, price.Success+price.Completion, notAck.GasRemaining)
			require.Equal(t, pending, w.value("pending", registryFinalKey([]byte(token))))
			w.commitRegistry(beforeSettlement)
			// Open an actual block after reconstructing the pending trie state.
			h := w.next(true)
			w.beginRegistry(h)
			w.status(token, true, false)
			require.Equal(t, pending, w.value("pending", registryFinalKey([]byte(token))))
			w.commitRegistry(h)
			m := w.meta([]data.HeaderHandler{h}, []data.HeaderHandler{b0})
			for _, ref := range [][]byte{m, w.meta(nil, nil)} {
				b := w.next(false, ref)
				w.beginRegistry(b)
				w.status(token, true, false)
				w.commitRegistry(b)
			}
			b := w.next(false, w.meta(nil, nil))
			parentRoot := w.root()
			w.beginRegistry(b)
			w.status(token, true, true)
			require.Empty(t, w.value("pending", registryFinalKey([]byte(token))))
			require.NoError(t, qualContainmentBalance(w.store, 55))
			w.revert()
			require.Equal(t, parentRoot, w.root())
			require.NoError(t, w.registry.BeginExecution())
			// Replacement of promoting block restores the complete pending record.
			check := w.next(false)
			w.beginRegistry(check)
			w.status(token, true, false)
			require.Equal(t, pending, w.value("pending", registryFinalKey([]byte(token))))
			w.revert()
			w.beginRegistry(b)
			w.status(token, true, true)
			w.commitRegistry(b)
			w.restart()
			read = readOrigins()
			require.NotNil(t, read)
			retentionRoot, retentionJournal = w.root(), w.store.JournalLen()
			origins, err = read(retentionRoot)
			require.NoError(t, err)
			require.Equal(t, map[string]struct{}{string(origin): {}}, origins)
			lastUse = w.registry.settlement.retentionLastUseReader()
			require.NotNil(t, lastUse)
			finalOrigins, err = lastUse(retentionRoot)
			require.NoError(t, err)
			require.Equal(t, map[string]struct{}{string(origin): {}}, finalOrigins,
				"the settled final ordinal is the registry class's last source use")
			require.Equal(t, retentionRoot, w.root())
			require.Equal(t, retentionJournal, w.store.JournalLen())

			// The source owner pays for another delivery, not the local finalizer.
			call := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
			_, err = meta.funding.RedriveRegistryDelta(call, []byte(token), 0, 0, shards, cost-1)
			require.ErrorIs(t, err, ErrCarrierUnderfunded)
			require.Empty(t, call.OutputAccounts)
			remaining, err = meta.funding.RedriveRegistryDelta(call, []byte(token), 0, 0, shards, cost+9)
			require.NoError(t, err)
			require.Equal(t, uint64(9), remaining)
			b1, replay := w.delivery(token, sp279Deltas(t, call)[0], false)
			w.beginRegistry(b1)
			r17AssertRegistryRedriveReadFaults(t, w, replay, true)
			journal := w.store.JournalLen()
			ack, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, replay)
			require.NoError(t, err)
			require.Equal(t, [][]byte{[]byte(token), sp238ELimit(0)}, ack.ReturnData)
			require.Equal(t, price.Success+price.Completion, ack.GasRemaining)
			require.Equal(t, journal, w.store.JournalLen(), "settled redrive must not apply again")
			w.commitRegistry(b1)
			callback = sp279Callback(token, 0, 0, ack.GasRemaining)
			callback.Arguments = append(callback.Arguments[:1], ack.ReturnData...)
			_, result, err := meta.funding.AcknowledgeRegistryDelta(callback, shards)
			require.NoError(t, err)
			require.True(t, result.Applied)
			require.Equal(t, price.Completion, result.Completion)
			require.Equal(t, price.Success, result.Remaining)
			require.True(t, meta.state(RegistryDeltaCarrierClass, member).HasOutcome(0))
		})
	}
}

func TestQualSP222RegistryPendingRollbackAndUnavailableOrigin(t *testing.T) {
	const token = "TOKEN-abcdef"
	price := sp238ERegistryDeltaPriced
	meta := sp238ERegistryWith(t, price)
	require.NoError(t, meta.registration.RegisterToken(sp279Creator(token, sp279Total(price, 3))))
	_, outputs, err := meta.boundary.Commit()
	require.NoError(t, err)
	w := newRegistrySettlementWorld(t, false)
	initialRoot := w.root()
	b, in := w.delivery(token, sp279Deltas(t, outputs[0])[0], false)
	// The native delivery owner has not yet opened an executing block.
	before := w.store.JournalLen()
	out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	require.Nil(t, out)
	require.Equal(t, before, w.store.JournalLen())
	w.beginRegistry(b)
	gas := in.GasProvided
	in.GasProvided = price.Destination
	before = w.store.JournalLen()
	out, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	require.Nil(t, out)
	require.Equal(t, before, w.store.JournalLen())
	in.GasProvided = gas
	out, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.NoError(t, err)
	require.Empty(t, out.ReturnData)
	w.status(token, true, false)
	w.revert()
	w.restart()
	// A replacement of the delivery block discards the staged record.
	w.status(token, false, false)
	account, err := w.registry.systemAccount()
	require.NoError(t, err)
	require.Nil(t, account, "the first delivery account is rolled back together with its manifest")
	w.beginRegistry(b)
	out, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.NoError(t, err)
	require.Empty(t, out.ReturnData)
	w.status(token, true, false)
	w.commitRegistry(b)
	w.restart()
	w.status(token, true, false)
	// The original shard callback runs before the asynchronous executor
	// replaces the native parent context. The importer must refresh the
	// same projection *after* the context rewinds, without an ordinary-path
	// hook or a second registry owner.
	require.NoError(t, w.registry.BeginExecution())
	require.NoError(t, w.store.RecreateTrie(holders.NewDefaultRootHashesHolder(initialRoot)))
	replacement := *b.(*block.HeaderV3)
	replacement.MetaBlockHashes = nil
	replacement.MiniBlockHeaders = nil
	require.NoError(t, w.begin(&replacement))
	w.status(token, false, false)
	w.revert()
}
