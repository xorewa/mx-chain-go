package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/headerCheck"
	"github.com/multiversx/mx-chain-go/sharding"
	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// Ordinary pool membership and a genuine committed trie proof from the
// existing synthetic native B/H/S/M fixture. No carrier or value effect is
// constructed. The standing native verifier uses an ephemeral test roster.
func TestDep2Round31RecipientSourceProofBudgetAndUnavailableHistory(t *testing.T) {
	f := newCanonicalTestFixture(t, 1, 0)
	coord, err := sharding.NewMultiShardCoordinator(3, f.consumer)
	require.NoError(t, err)
	// An actual ordinary signed transaction, with ephemeral TEST ONLY keys.
	private, public := qualNativeAccountKeyGen.GeneratePair()
	sender, err := public.ToByteArray()
	require.NoError(t, err)
	for coord.ComputeId(sender) != f.producer || core.IsSmartContractAddress(sender) || core.IsSystemAccountAddress(sender) {
		private, public = qualNativeAccountKeyGen.GeneratePair()
		sender, err = public.ToByteArray()
		require.NoError(t, err)
	}
	tx := &transaction.Transaction{SndAddr: sender, RcvAddr: bytes.Repeat([]byte{4}, 32), Value: big.NewInt(7),
		GasLimit: 50000, GasPrice: 1000000000, ChainID: []byte("unit-chain"), Version: core.InitialVersionOfTransaction}
	msg, err := tx.GetDataForSigning(qualNativeHexConverter, &marshal.JsonMarshalizer{}, f.r.codec.hasher)
	require.NoError(t, err)
	tx.Signature, err = (&singlesig.Ed25519Signer{}).Sign(private, msg)
	require.NoError(t, err)
	require.NoError(t, tx.CheckIntegrity())
	require.Equal(t, f.producer, coord.ComputeId(tx.SndAddr))
	require.Equal(t, f.consumer, coord.ComputeId(tx.RcvAddr))
	txHash := f.hash(f.encode(t, tx))
	mini := &block.MiniBlock{Type: block.TxBlock, SenderShardID: f.producer, ReceiverShardID: f.consumer, TxHashes: [][]byte{txHash}}
	miniHash := f.hash(f.encode(t, mini))
	desc := block.MiniBlockHeader{Hash: miniHash, TxCount: 1, Type: mini.Type, SenderShardID: f.producer, ReceiverShardID: f.consumer}
	s, h := &block.HeaderV3{}, &block.HeaderV3{}
	require.NoError(t, s.Unmarshal(f.w.Account.ExecutedHeader))
	require.NoError(t, h.Unmarshal(f.w.Account.Header))
	h.ExecutionResults[0].MiniBlockHeaders = []block.MiniBlockHeader{desc}
	f.w.Account.Header = f.encode(t, h)
	f.w.HeaderProof = f.proof(t, h, f.w.Account.Header)
	f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
	f.metas[0].ShardInfo[0].ShardMiniBlockHeaders = []block.MiniBlockHeader{desc}
	legacy := &block.MetaBlock{Nonce: 29, Round: 39, Epoch: 4, ChainID: []byte("unit-chain"), RandSeed: []byte{29}}
	f.metas[0].PrevHash = f.hash(f.encode(t, legacy))
	f.metas[0].PrevRandSeed = bytes.Clone(legacy.RandSeed)
	f.rechain(t)
	qualF4RecipientNativeProofs(t, f)
	b := &block.HeaderV3{}
	require.NoError(t, b.Unmarshal(f.w.Consumer))
	b.MiniBlockHeaders = []block.MiniBlockHeader{desc}
	b.MetaBlockHashes = nil
	for _, raw := range f.w.MetaHeaders {
		b.MetaBlockHashes = append(b.MetaBlockHashes, f.hash(raw))
	}
	bHash := f.hash(f.encode(t, b))

	source := &sp222Source{headers: map[string]data.HeaderHandler{}, proofs: map[string]data.HeaderProofHandler{}}
	hold := func(header data.HeaderHandler, proofRaw []byte) {
		hash := f.hash(f.encode(t, header))
		source.headers[string(hash)] = header
		if len(proofRaw) > 0 {
			p := &block.HeaderProof{}
			require.NoError(t, p.Unmarshal(proofRaw))
			source.proofs[string(hash)] = p
		}
	}
	hold(s, nil)
	hold(legacy, nil)
	hold(h, f.w.HeaderProof)
	for i, m := range f.metas {
		hold(m, f.w.MetaProofs[i])
	}
	native := pools.CreatePoolsHolder(3, f.consumer)
	t.Cleanup(func() { require.NoError(t, native.Close()) })
	store := qualContainmentStore(t)
	args := ArgsFinalityImport{Accounts: store, Marshaller: f.reader.accounts.args.Marshaller, Hasher: f.reader.accounts.args.Hasher,
		SelfShardID: f.consumer, Source: source, Validator: f.reader.validator, Proofs: f.reader.proofs,
		Integrity: f.reader.integrity, Exclusions: f.reader.exclusions, MaxRecordBytes: 4096,
		Activation: func(uint32, uint64) error { return nil }, RecipientPools: native, RecipientEvidenceBytes: 1 << 16,
		RecipientProofFlags: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), RecipientProofTrieDepth: 5}
	owner, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, owner.BeginBlock(b, bHash))
	t.Cleanup(func() { owner.EndBlock(false) })
	native.MiniBlocks().Put(miniHash, mini, mini.Size())
	native.Transactions().AddData(txHash, tx, tx.Size(), process.ShardCacherIdentifier(f.producer, f.consumer))
	root, journal := qualSP224State(t, store)
	acquire := func() *recipientNativeOriginal {
		member, e := owner.readRecipientNativeOriginal(coord, f.producer, txHash)
		require.NoError(t, e)
		require.NotNil(t, member)
		return member
	}
	member := acquire()
	origin := f.hash(f.w.Account.ExecutedHeader)
	require.Equal(t, origin, member.origin)
	expectedRoot, err := f.s.RootHash()
	require.NoError(t, err)
	require.Equal(t, expectedRoot, member.root)

	// The retained origin itself is necessary even when the carrier
	// and every metachain reference are available.
	delete(source.headers, string(origin))
	none, err := owner.readRecipientNativeOriginal(coord, f.producer, txHash)
	require.Error(t, err)
	require.Nil(t, none)
	hold(s, nil)

	t.Run("consumer evidence budget cannot omit its own identity", func(t *testing.T) {
		limit := owner.args.RecipientEvidenceBytes
		owner.args.RecipientEvidenceBytes = len(f.encode(t, b)) + len(bHash) + len(txHash) - 1
		defer func() { owner.args.RecipientEvidenceBytes = limit }()
		member, err := owner.readRecipientNativeOriginal(coord, f.producer, txHash)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Nil(t, member)
	})
	t.Run("ordinary pool membership cannot replace unavailable meta header", func(t *testing.T) {
		ref := b.MetaBlockHashes[len(b.MetaBlockHashes)-1]
		original := source.headers[string(ref)]
		require.NotNil(t, original)
		delete(source.headers, string(ref))
		defer func() { source.headers[string(ref)] = original }()
		member, err := owner.readRecipientNativeOriginal(coord, f.producer, txHash)
		require.Error(t, err)
		require.Nil(t, member)
	})
	t.Run("native origin must fit the remaining evidence budget", func(t *testing.T) {
		// Count only the objects preceding the executed origin, using their
		// native encoded widths. The selected origin is available but exceeds
		// this independently computed remaining allowance by one byte.
		need := len(f.encode(t, b)) + len(bHash) + len(txHash) + len(miniHash) + len(f.encode(t, mini)) + len(f.encode(t, tx))
		for i, m := range f.metas {
			need += len(f.hash(f.encode(t, m))) + len(f.encode(t, m)) + len(f.w.MetaProofs[i])
		}
		need += len(f.hash(f.encode(t, h))) + len(f.encode(t, h)) + len(f.w.HeaderProof)
		need += len(f.encode(t, s)) + len(origin)
		limit := owner.args.RecipientEvidenceBytes
		owner.args.RecipientEvidenceBytes = need - 1
		defer func() { owner.args.RecipientEvidenceBytes = limit }()
		member, err := owner.readRecipientNativeOriginal(coord, f.producer, txHash)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Nil(t, member)
	})
	require.NotNil(t, acquire())

	// Each following consumer has a fresh local read-only store. The native
	// source and pool data are the same ephemeral ordinary fixture, never
	// an effect or a terminal continuation.
	readVariant := func(t *testing.T, variant *block.HeaderV3) (*recipientNativeOriginal, error) {
		t.Helper()
		localArgs := args
		localArgs.Accounts = qualContainmentStore(t)
		local, err := NewFinalityImport(localArgs)
		require.NoError(t, err)
		require.NoError(t, local.BeginBlock(variant, f.hash(f.encode(t, variant))))
		defer local.EndBlock(false)
		root, journal := qualSP224State(t, localArgs.Accounts)
		member, err := local.readRecipientNativeOriginal(coord, f.producer, txHash)
		after, afterJournal := qualSP224State(t, localArgs.Accounts)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		return member, err
	}
	t.Run("foreign chain header is not selected native history", func(t *testing.T) {
		other := &block.HeaderV3{}
		require.NoError(t, other.Unmarshal(f.encode(t, b)))
		other.ChainID = []byte("test-other-chain")
		member, err := readVariant(t, other)
		require.ErrorIs(t, err, headerCheck.ErrInvalidChainID)
		require.Nil(t, member)
	})
	t.Run("another ordinary miniblock has no finalized projection", func(t *testing.T) {
		second := &transaction.Transaction{}
		require.NoError(t, second.Unmarshal(f.encode(t, tx)))
		second.Nonce++
		raw, err := second.GetDataForSigning(qualNativeHexConverter, &marshal.JsonMarshalizer{}, f.r.codec.hasher)
		require.NoError(t, err)
		second.Signature, err = (&singlesig.Ed25519Signer{}).Sign(private, raw)
		require.NoError(t, err)
		require.NoError(t, second.CheckIntegrity())
		secondHash := f.hash(f.encode(t, second))
		require.NotEqual(t, txHash, secondHash)
		otherMini := &block.MiniBlock{Type: mini.Type, SenderShardID: f.producer, ReceiverShardID: f.consumer,
			TxHashes: [][]byte{txHash, secondHash}}
		otherHash := f.hash(f.encode(t, otherMini))
		require.NotEqual(t, miniHash, otherHash)
		native.MiniBlocks().Put(otherHash, otherMini, otherMini.Size())
		other := &block.HeaderV3{}
		require.NoError(t, other.Unmarshal(f.encode(t, b)))
		other.MiniBlockHeaders = []block.MiniBlockHeader{{Hash: otherHash, TxCount: 2, Type: mini.Type,
			SenderShardID: f.producer, ReceiverShardID: f.consumer}}
		member, err := readVariant(t, other)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Nil(t, member)
	})
	t.Run("retained carrier proof fails native verifier", func(t *testing.T) {
		carrierHash := f.hash(f.encode(t, h))
		original := source.proofs[string(carrierHash)]
		require.NotNil(t, original)
		p := &block.HeaderProof{}
		require.NoError(t, p.Unmarshal(f.encode(t, original)))
		require.NotEmpty(t, p.AggregatedSignature)
		p.AggregatedSignature[0] ^= 1
		source.proofs[string(carrierHash)] = p
		defer func() { source.proofs[string(carrierHash)] = original }()
		member, err := owner.readRecipientNativeOriginal(coord, f.producer, txHash)
		require.Error(t, err)
		require.Nil(t, member)
	})
	require.NotNil(t, acquire())

	proof := AccountItemWitness{AccountProof: f.w.Account.AccountProof, DataProof: f.w.Account.DataProof}
	item, err := owner.readRecipientSourceItem(acquire(), core.SystemAccountAddress, f.originKey, proof)
	require.NoError(t, err)
	require.Equal(t, f.expected, item.record)
	t.Run("overbudget proof never consumes the reference", func(t *testing.T) {
		member := acquire()
		allowance := member.effectProofBytes
		witness := AccountItemWitness{AccountProof: [][]byte{make([]byte, allowance+1)}, DataProof: proof.DataProof}
		item, err := owner.readRecipientSourceItem(member, core.SystemAccountAddress, f.originKey, witness)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Nil(t, item)
		require.Equal(t, allowance, member.effectProofBytes)
	})
	t.Run("within-budget damaged proof cannot return native data", func(t *testing.T) {
		member := acquire()
		allowance := member.effectProofBytes
		bad := cloneCanonicalResultWitness(canonicalResultWitness{Account: proof}).Account
		require.NotEmpty(t, bad.DataProof)
		require.NotEmpty(t, bad.DataProof[0])
		bad.DataProof[0][0] ^= 1
		proofSize := 0
		for _, nodes := range [][][]byte{bad.AccountProof, bad.DataProof} {
			for _, node := range nodes {
				proofSize += len(node)
			}
		}
		item, err := owner.readRecipientSourceItem(member, core.SystemAccountAddress, f.originKey, bad)
		require.Error(t, err)
		require.Nil(t, item)
		require.Equal(t, allowance-len(core.SystemAccountAddress)-len(f.originKey)-proofSize, member.effectProofBytes)
	})
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
