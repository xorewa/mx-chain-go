package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	trietest "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// An ordinary real account store has no admitted native source, receipt,
// resource or terminal owner. The held methods must return no effect and
// leave the existing store unchanged.
func TestR41NativePartitionMissingOwnersRefuse(t *testing.T) {
	f := routeOperationTransferFixture(t, core.BuiltInFunctionESDTTransfer, "source")
	root, err := f.store.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := f.store.JournalLen()

	setup := &SetupShard{args: ArgsSetupShard{Accounts: f.store, Coordinator: f.args.ShardCoordinator}}
	owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: setup, Holder: &HolderDecisionAdmission{}}}
	out, err := owner.completeNativeDirectFTSourceEffect(nil, nil, nil, directFTRecordLimits{}, 0, directFTTerminalLimits{}, nil, 0)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Nil(t, out)
	read, err := owner.readSelectedLocalDirectFTSource(nil, nil, nil, directFTRecordLimits{}, nil)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Nil(t, read)
	out, result, gas, err := owner.executeNativeDirectFTRecipientSettlement(nil, nil, nativeValueOriginal{}, nil, nil, positionTransferBinding{}, nil, nil, 0, nil)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Nil(t, out)
	require.Nil(t, result)
	require.Zero(t, gas)
	out, err = owner.executeNativeDirectFTRecipientCredit(nil, nil, nativeValueOriginal{}, nil, nil, positionTransferBinding{}, nil)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Nil(t, out)

	source, original, err := owner.readNativeDirectFTCompletionOriginal(nil, nil, directFTRecordLimits{}, 0)
	require.ErrorIs(t, err, errValueEffectCompletion)
	require.Nil(t, source)
	require.Nil(t, original)
	gate := &nativeDirectFTSourceGate{}
	require.ErrorIs(t, gate.reserve(), errDirectHolderRoute)
	require.ErrorIs(t, gate.persistRecord(nil, nil), errDirectHolderRoute)
	require.ErrorIs(t, gate.CheckTransfer("ordinary", nil, nil, nil), errDirectHolderRoute)

	// No terminal effect, original or membership exists in this fixture.
	raw, err := bindDirectFTTerminalResult(nil, nil, "", SourceReceiptCoordinates{}, nil, directFTTerminalLimits{})
	require.ErrorIs(t, err, errValueEffectCompletion)
	require.Nil(t, raw)
	require.False(t, boundDirectFTTerminalOriginal(directFTTerminalRecord{}, nil, nil, nil, nil, SourceReceiptCoordinates{}))
	terminal := &recipientNativeDirectFTTerminal{result: &smartContractResult.SmartContractResult{}}
	finality := &FinalityImport{}
	require.ErrorIs(t, finality.currentNativeDirectFTTerminal(terminal, SourceReceiptCoordinates{}), ErrFinalityImport)
	got, err := finality.readRecipientDirectFTItemsFromHeldTrie(nil, nil, nil, directFTRecordLimits{}, nil, nil)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, got)
	var membership *recipientNativeOriginal
	got, err = membership.decodeSourceEffect(nil, nil, nil, nil, nil, nil)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, got)
	require.False(t, membership.bindsSourceEffect(nil, nil, nil, nativeValidation.NativeValidationSource{}, nil, nil, nil))

	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, f.store.JournalLen())
	require.Equal(t, int64(100), f.balance(t, f.source).Int64())
	require.Equal(t, int64(20), f.balance(t, f.destination).Int64())
}

// This is a detached codec specimen: the byte markers are not identities
// from any source, result or execution owner. No admission is inferred.
func TestR41NativePartitionDetachedTerminalFields(t *testing.T) {
	codec := sp238SCodec(t, qualRegistrationStore(t, 0))
	limits := directFTTerminalLimits{dataBytes: 512, baselineBytes: 32}
	record := directFTTerminalRecord{
		kind:    directFTSettlementResult,
		effect:  bytes.Repeat([]byte{1}, codec.hasher.Size()),
		context: bytes.Repeat([]byte{2}, codec.hasher.Size()),
	}
	fields, err := record.fields(codec, limits)
	require.NoError(t, err)
	require.Len(t, fields, 5)
	require.Equal(t, []byte("SETTLED"), fields[4])
	require.Equal(t, record.effect, fields[1])
	require.Equal(t, record.context, fields[2])
	raw, err := encodeDirectFTTerminal(codec, record, limits)
	require.NoError(t, err)
	read, err := decodeDirectFTTerminal(codec, raw, limits)
	require.NoError(t, err)
	require.Equal(t, record, read)

	// A display-only settlement cannot also contain a return field.
	record.baseline = []byte("detached")
	fields, err = record.fields(codec, limits)
	require.ErrorIs(t, err, errValueEffectCompletion)
	require.Nil(t, fields)
	record.kind = directFTRefundResult
	fields, err = record.fields(codec, limits)
	require.ErrorIs(t, err, errValueEffectCompletion)
	require.Nil(t, fields)
	record.refundTo = bytes.Repeat([]byte{3}, len(core.SystemAccountAddress))
	fields, err = record.fields(codec, limits)
	require.NoError(t, err)
	require.Len(t, fields, 6)
	require.Equal(t, record.baseline, fields[4])
	require.Equal(t, record.refundTo, fields[5])
	limited := limits
	limited.baselineBytes = len(record.baseline) - 1
	fields, err = record.fields(codec, limited)
	require.ErrorIs(t, err, errValueEffectCompletion)
	require.Nil(t, fields)
}

// The original finality store is present, but no native execution is
// currently open and the requested detached source is not retained.
func TestR41NativePartitionUnavailableHistory(t *testing.T) {
	n := newSP222Node(t, 1, true)
	root, journal := qualSP224State(t, n.store)
	remaining := 4096
	chain, err := n.imp.recipientMetaChain([][]byte{bytes.Repeat([]byte{0x71}, n.imp.args.Hasher.Size())}, &remaining)
	require.Error(t, err)
	require.Nil(t, chain)
	require.Equal(t, 4096, remaining)

	carrier, err := n.imp.recipientSourceCarrier(&block.MetaBlockV3{}, 0, nil, &remaining)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, carrier)
	require.Equal(t, 4096, remaining)

	// An unrelated shard proposal is not a substitute for an available
	// source. A matching shard with unavailable storage must likewise
	// return no carrier; no proof or protected item is fabricated.
	meta := &block.MetaBlockV3{ShardInfoProposal: []block.ShardDataProposal{
		{ShardID: 2, HeaderHash: bytes.Repeat([]byte{0x73}, n.imp.args.Hasher.Size())},
		{ShardID: 0, HeaderHash: bytes.Repeat([]byte{0x74}, n.imp.args.Hasher.Size())},
	}}
	carrier, err = n.imp.recipientSourceCarrier(meta, 0, nil, &remaining)
	require.Error(t, err)
	require.Nil(t, carrier)
	require.Equal(t, 4096, remaining)

	// No deployment identity exists in the detached import.
	require.ErrorIs(t, (&FinalityImport{}).verifyNativeInitialPlane(nil, NativeInitialPlaneBinding{}), ErrFinalityImport)

	// These empty, detached DTOs carry no authenticated result. Closing
	// the execution boundary must refuse even when the owner is named.
	terminal := &recipientNativeDirectFTTerminal{
		owner: n.imp, member: &recipientNativeMember{projection: &canonicalResultProjection{}},
		result: &smartContractResult.SmartContractResult{},
	}
	require.ErrorIs(t, n.imp.currentNativeDirectFTTerminal(terminal, SourceReceiptCoordinates{}), ErrFinalityImport)
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// An ordinary logical read cannot be relied on when the detached physical
// tracker is absent or contains a pre-existing record. Neither case can
// establish the required nonmembership.
func TestR41NativePartitionNonmembershipRefusesIncompletePhysicalRead(t *testing.T) {
	codec := sp238SCodec(t, qualRegistrationStore(t, 0))
	reader := &holderPriorReader{codec: codec}
	tracker := &trietest.DataTrieTrackerStub{}
	require.ErrorIs(t, reader.requireNativeInitialNonmembership(tracker), ErrFinalityImport)
	calls := 0
	tracker.SetDataTrie(&trietest.TrieStub{GetCalled: func(key []byte) ([]byte, uint32, error) {
		calls++
		require.Equal(t, []byte(networkPlaneHeadKey), key)
		return []byte("existing detached data"), 0, nil
	}})
	require.ErrorIs(t, reader.requireNativeInitialNonmembership(tracker), ErrFinalityImport)
	require.Equal(t, 1, calls)
}
