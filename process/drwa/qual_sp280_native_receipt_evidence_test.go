package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

func TestQualSP280NativeReceiptCanonicalMembership(t *testing.T) {
	f := newCanonicalTestFixture(t, core.MetachainShardId, core.MetachainShardId)
	w := sp223New(t, sp223Ample())
	w.reader = f.reader
	w.build()
	original := w.hasher.Compute("native-original")
	record := sp280LifecycleFixture(original)
	payload, err := encodeNativeLifecycleReceipt(w.host.args.Records, record)
	require.NoError(t, err)
	wire := f.encode(t, &receipt.Receipt{TxHash: original, SndAddr: record.Payer, Value: big.NewInt(0), Data: payload})
	receiptBlock := f.encode(t, &block.MiniBlock{Type: block.ReceiptBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: core.MetachainShardId, TxHashes: [][]byte{f.hash(wire)}})
	// ReceiptHash is the ordered native Batch of self-miniblock hashes,
	// not the block's account root or a SCR miniblock membership proof.
	other := f.encode(t, &block.MiniBlock{Type: block.SmartContractResultBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: core.MetachainShardId, TxHashes: [][]byte{f.hash([]byte("other native result"))}})
	native := NativeLifecycleReceiptEvidence{Miniblocks: [][]byte{other, receiptBlock}, ReceiptPayloads: [][]byte{wire}}
	setCommitment := func(n NativeLifecycleReceiptEvidence) []byte {
		hashes := make([][]byte, 0, len(n.Miniblocks))
		for _, raw := range n.Miniblocks {
			hashes = append(hashes, f.hash(raw))
		}
		f.metas[0].ExecutionResults[0].ReceiptsHash = f.hash(f.encode(t, &batch.Batch{Data: hashes}))
		f.w.Account.Header = f.encode(t, f.metas[0])
		f.rechain(t)
		w.block.hash, w.block.header = f.bHash, f.w.Consumer
		return sp223Evidence(t, f.w)
	}
	evidence := setCommitment(native)
	var absent *ConvergenceHost
	_, err = absent.ReadCanonicalNativeLifecycleReceipt(original, evidence, native)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	_, err = w.host.ReadCanonicalNativeLifecycleReceipt(nil, evidence, native)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	refuse := func(evidence []byte, native NativeLifecycleReceiptEvidence, expected error) {
		t.Helper()
		root, journal := qualSP224State(t, w.store)
		sourceRoot, sourceJournal := qualSP224State(t, f.s)
		got, e := w.host.ReadCanonicalNativeLifecycleReceipt(original, evidence, native)
		require.ErrorIs(t, e, expected)
		require.Nil(t, got)
		after, at := qualSP224State(t, w.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
		after, at = qualSP224State(t, f.s)
		require.Equal(t, sourceRoot, after)
		require.Equal(t, sourceJournal, at)
	}
	refuse([]byte("broken"), native, errConvergence)
	hash := bytes.Clone(w.block.hash)
	w.block.hash = nil
	refuse(evidence, native, ErrFinalityImport)
	w.block.hash = bytes.Repeat([]byte{9}, len(hash))
	refuse(evidence, native, ErrInvalidAccountWitness)
	w.block.hash = hash
	// Count real proof callbacks, without changing their results.
	proofCalls := 0
	f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofCalls++ }}
	refuse(evidence, NativeLifecycleReceiptEvidence{Miniblocks: [][]byte{make([]byte, 1<<20)}}, ErrSourceReceiptInvalid)
	require.Zero(t, proofCalls, "oversize receipt evidence must refuse before context proof verification")
	refuse(evidence, NativeLifecycleReceiptEvidence{Miniblocks: native.Miniblocks, ReceiptPayloads: [][]byte{nil}}, ErrSourceReceiptInvalid)
	require.Zero(t, proofCalls, "empty receipt payload must refuse before context proof verification")

	proved, err := w.host.ReadCanonicalNativeLifecycleReceipt(original, evidence, native)
	require.NoError(t, err)
	require.Positive(t, proofCalls, "accepted control actually verifies context proofs")
	var absentReceipt *CanonicalLifecycleReceipt
	_, nothing, _ := absentReceipt.Snapshot()
	require.Empty(t, nothing)
	got, origin, asOf := proved.Snapshot()
	require.Equal(t, record, got)
	got.Payer[0] ^= 0xff
	got.FeeAtomic.SetInt64(0)
	again, _, _ := proved.Snapshot()
	require.Equal(t, record, again)
	require.Equal(t, record.Coordinates, asOf)
	require.Equal(t, f.hash(f.w.Account.ExecutedHeader), origin)
	// The proved local-refund record cannot authenticate a remote carrier.
	scr := &smartContractResult.SmartContractResult{OriginalTxHash: original, PrevTxHash: original, SndAddr: bytes.Clone(core.ESDTSCAddress), RcvAddr: bytes.Clone(record.Payer), Value: new(big.Int).Set(record.RefundAtomic), Data: []byte("@6f6b")}
	require.ErrorIs(t, proved.VerifyRemoteRefundSCR(scr), ErrSourceReceiptInvalid)
	remote := record
	remote.LocalRefund = false
	remote.RefundSCRHash = f.hash(f.encode(t, scr))
	remotePayload, err := encodeNativeLifecycleReceipt(w.host.args.Records, remote)
	require.NoError(t, err)
	remoteWire := f.encode(t, &receipt.Receipt{TxHash: original, SndAddr: record.Payer, Value: big.NewInt(0), Data: remotePayload})
	remoteMini := f.encode(t, &block.MiniBlock{Type: block.ReceiptBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: core.MetachainShardId, TxHashes: [][]byte{f.hash(remoteWire)}})
	remoteNative := NativeLifecycleReceiptEvidence{Miniblocks: [][]byte{other, remoteMini}, ReceiptPayloads: [][]byte{remoteWire}}
	provedRemote, err := w.host.ReadCanonicalNativeLifecycleReceipt(original, setCommitment(remoteNative), remoteNative)
	require.NoError(t, err)
	require.NoError(t, provedRemote.VerifyRemoteRefundSCR(scr))
	remoteSnapshot, _, _ := provedRemote.Snapshot()
	require.Equal(t, remote.RefundSCRHash, remoteSnapshot.RefundSCRHash)
	remoteSnapshot.RefundSCRHash[0] ^= 0xff
	require.NoError(t, provedRemote.VerifyRemoteRefundSCR(scr), "snapshot cannot change canonical carrier")
	require.ErrorIs(t, absentReceipt.VerifyRemoteRefundSCR(scr), ErrSourceReceiptInvalid)
	require.ErrorIs(t, provedRemote.VerifyRemoteRefundSCR(nil), ErrSourceReceiptInvalid)
	for _, alter := range []func(*smartContractResult.SmartContractResult){
		func(v *smartContractResult.SmartContractResult) { v.OriginalTxHash = nil },
		func(v *smartContractResult.SmartContractResult) { v.PrevTxHash = nil },
		func(v *smartContractResult.SmartContractResult) { v.SndAddr = nil },
		func(v *smartContractResult.SmartContractResult) { v.RcvAddr = nil },
		func(v *smartContractResult.SmartContractResult) { v.Value = big.NewInt(1) },
		func(v *smartContractResult.SmartContractResult) { v.Value = nil },
		func(v *smartContractResult.SmartContractResult) { v.Data = []byte("different carrier bytes") },
	} {
		bad := *scr
		alter(&bad)
		require.ErrorIs(t, provedRemote.VerifyRemoteRefundSCR(&bad), ErrSourceReceiptInvalid)
	}
	badProof := *provedRemote
	sentinel := errors.New("native codec fault")
	badProof.marshaller = &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) { return nil, sentinel }}
	require.ErrorIs(t, badProof.VerifyRemoteRefundSCR(scr), sentinel)
	evidence = setCommitment(native)
	_, err = w.host.ReadCanonicalNativeLifecycleReceipt(w.hasher.Compute("absent"), evidence, native)
	require.ErrorIs(t, err, ErrSourceReceiptNotFound)
	for _, bad := range []NativeLifecycleReceiptEvidence{
		{},
		{Miniblocks: [][]byte{receiptBlock, other}, ReceiptPayloads: [][]byte{wire}},
		{Miniblocks: native.Miniblocks},
		{Miniblocks: native.Miniblocks, ReceiptPayloads: [][]byte{bytes.Clone(wire[:len(wire)-1])}},
		{Miniblocks: native.Miniblocks, ReceiptPayloads: [][]byte{wire, wire}},
	} {
		_, err = w.host.ReadCanonicalNativeLifecycleReceipt(original, evidence, bad)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrSourceReceiptNotFound)
	}
	bad := NativeLifecycleReceiptEvidence{Miniblocks: [][]byte{receiptBlock, receiptBlock}, ReceiptPayloads: [][]byte{wire}}
	_, err = w.host.ReadCanonicalNativeLifecycleReceipt(original, setCommitment(bad), bad)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	bad = NativeLifecycleReceiptEvidence{Miniblocks: [][]byte{f.encode(t, &block.MiniBlock{Type: block.ReceiptBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: core.MetachainShardId, TxHashes: [][]byte{f.hash(wire), f.hash(wire)}})}, ReceiptPayloads: [][]byte{wire, wire}}
	_, err = w.host.ReadCanonicalNativeLifecycleReceipt(original, setCommitment(bad), bad)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	future := record
	future.Coordinates.Nonce++
	futurePayload, err := encodeNativeLifecycleReceipt(w.host.args.Records, future)
	require.NoError(t, err)
	futureWire := f.encode(t, &receipt.Receipt{TxHash: original, SndAddr: record.Payer, Value: big.NewInt(0), Data: futurePayload})
	bad = NativeLifecycleReceiptEvidence{Miniblocks: [][]byte{f.encode(t, &block.MiniBlock{Type: block.ReceiptBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: core.MetachainShardId, TxHashes: [][]byte{f.hash(futureWire)}})}, ReceiptPayloads: [][]byte{futureWire}}
	_, err = w.host.ReadCanonicalNativeLifecycleReceipt(original, setCommitment(bad), bad)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	foreignMini := f.encode(t, &block.MiniBlock{Type: block.ReceiptBlock, SenderShardID: 0, ReceiverShardID: 0, TxHashes: [][]byte{f.hash(wire)}})
	bad = NativeLifecycleReceiptEvidence{Miniblocks: [][]byte{foreignMini}, ReceiptPayloads: [][]byte{wire}}
	_, err = w.host.ReadCanonicalNativeLifecycleReceipt(original, setCommitment(bad), bad)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	// Duplicate execution membership is never a second accepting result.
	f.metas[0].ExecutionResults = append(f.metas[0].ExecutionResults, f.metas[0].ExecutionResults[0])
	_, err = w.host.ReadCanonicalNativeLifecycleReceipt(original, setCommitment(native), native)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSourceReceiptNotFound)
	f.metas[0].ExecutionResults = f.metas[0].ExecutionResults[:1]
	empty := NativeLifecycleReceiptEvidence{}
	_, err = w.host.ReadCanonicalNativeLifecycleReceipt(original, setCommitment(empty), empty)
	require.ErrorIs(t, err, ErrSourceReceiptNotFound)
}
