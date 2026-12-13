package drwa

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	nativeInterceptor "github.com/multiversx/mx-chain-go/process/interceptors/processor"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/trie/factory"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// claudeCovCanonicalRecipient is the standing SP2-44 canonical recipient
// world (qual_f4_sp244_recipient_original_test.go): the native header
// relation fixture with real native BLS proofs, actual recipient pools and
// importer, and a normal signed original in the producer's TxBlock. Two
// changes only:
//   - the committed source S additionally holds one direct-FT source record
//     for that original, written with the existing physical codec next to the
//     funding, accumulator and receipt records written by their own owners;
//   - the producer's SmartContractResultBlock carries TEST ONLY detached
//     results (one named as a settlement terminal, one whose sender is not in
//     the producer shard). Only native membership is under test; neither is
//     an admitted terminal, continuation or source completion.
type claudeCovCanonicalRecipient struct {
	f                  *canonicalTestFixture
	coord              sharding.Coordinator
	owner              *FinalityImport
	args               ArgsFinalityImport
	b                  *block.HeaderV3
	bHash, txHash      []byte
	s                  *block.HeaderV3
	pools              dataRetriever.PoolsHolder
	store              state.AccountsAdapter
	codec              *registrationRecords
	effects            *OpenEffects
	funding            *CarrierFunding
	domain             []byte
	limits             directFTRecordLimits
	keys               map[string][]byte
	records            map[string][]byte
	proofs             map[string]AccountItemWitness
	terminal, stranger *smartContractResult.SmartContractResult
	terminalHash       []byte
	strangerHash       []byte
	source             *sp222Source
	sHash, hHash       []byte
}

// Only this fixture needs to hold every proof node simultaneously, regardless
// of the shape of the trie built from the generated transaction.
type claudeCovRecipientPools struct {
	dataRetriever.PoolsHolder
	trieNodes storage.Cacher
}

func (p *claudeCovRecipientPools) TrieNodes() storage.Cacher {
	return p.trieNodes
}

func newClaudeCovCanonicalRecipient(t *testing.T) *claudeCovCanonicalRecipient {
	t.Helper()
	return newClaudeCovCanonicalRecipientFor(t, nil, nil)
}

func newClaudeCovCanonicalRecipientFor(t *testing.T, recipient, domain []byte) *claudeCovCanonicalRecipient {
	t.Helper()
	f := newCanonicalTestFixture(t, 1, 0)
	coord, err := sharding.NewMultiShardCoordinator(3, f.consumer)
	require.NoError(t, err)
	keyAt := func(shard uint32) (crypto.PrivateKey, []byte) {
		t.Helper()
		for {
			key, pub := qualNativeAccountKeyGen.GeneratePair()
			addr, e := pub.ToByteArray()
			require.NoError(t, e)
			if coord.ComputeId(addr) == shard && !core.IsSmartContractAddress(addr) && !core.IsSystemAccountAddress(addr) {
				return key, addr
			}
		}
	}
	senderKey, sender := keyAt(f.producer)
	if recipient == nil {
		_, recipient = keyAt(f.consumer)
	}
	require.Equal(t, f.consumer, coord.ComputeId(recipient))
	tx := &transaction.Transaction{Value: big.NewInt(0), SndAddr: sender, RcvAddr: recipient,
		Data: []byte("ESDTTransfer@544f4b454e2d616263646566@01"), GasLimit: 120000, GasPrice: 1000000000,
		ChainID: []byte("unit-chain"), Version: core.InitialVersionOfTransaction}
	msg, err := tx.GetDataForSigning(qualNativeHexConverter, &marshal.JsonMarshalizer{}, f.r.codec.hasher)
	require.NoError(t, err)
	tx.Signature, err = (&singlesig.Ed25519Signer{}).Sign(senderKey, msg)
	require.NoError(t, err)
	txHash := f.hash(f.encode(t, tx))
	mini := &block.MiniBlock{Type: block.TxBlock, SenderShardID: f.producer, ReceiverShardID: f.consumer, TxHashes: [][]byte{txHash}}
	miniHash := f.hash(f.encode(t, mini))
	descriptor := block.MiniBlockHeader{Hash: miniHash, TxCount: 1, Type: block.TxBlock, SenderShardID: f.producer, ReceiverShardID: f.consumer}

	terminal := &smartContractResult.SmartContractResult{Nonce: 1, Value: big.NewInt(0), SndAddr: bytes.Clone(sender),
		RcvAddr: bytes.Clone(recipient), Data: []byte(directFTSettlementResult + "@01"), PrevTxHash: bytes.Clone(txHash),
		OriginalTxHash: bytes.Clone(txHash), GasPrice: tx.GasPrice, GasLimit: 70, CallType: vmdata.DirectCall}
	stranger := &smartContractResult.SmartContractResult{Nonce: 2, Value: big.NewInt(0), SndAddr: bytes.Clone(recipient),
		RcvAddr: bytes.Clone(recipient), Data: []byte(directFTSettlementResult + "@02"), PrevTxHash: bytes.Clone(txHash),
		OriginalTxHash: bytes.Clone(txHash), GasPrice: tx.GasPrice, GasLimit: 70, CallType: vmdata.DirectCall}
	terminalHash, strangerHash := f.hash(f.encode(t, terminal)), f.hash(f.encode(t, stranger))
	resultMini := &block.MiniBlock{Type: block.SmartContractResultBlock, SenderShardID: f.producer,
		ReceiverShardID: f.consumer, TxHashes: [][]byte{terminalHash, strangerHash}}
	resultMiniHash := f.hash(f.encode(t, resultMini))
	resultDescriptor := block.MiniBlockHeader{Hash: resultMiniHash, TxCount: 2, Type: block.SmartContractResultBlock,
		SenderShardID: f.producer, ReceiverShardID: f.consumer}
	s, h := &block.HeaderV3{}, &block.HeaderV3{}
	require.NoError(t, s.Unmarshal(f.w.Account.ExecutedHeader))
	require.NoError(t, h.Unmarshal(f.w.Account.Header))
	coords := receiptCoordinatesOf(s)
	budget := binary.BigEndian.AppendUint64(nil, 2)
	budget = binary.BigEndian.AppendUint64(budget, uint64(len(sp223BudgetKey)+32+len(scopedExemptKey())+scopedExemptRecordBytes))
	budget = binary.BigEndian.AppendUint64(budget, uint64(coords.Epoch))
	budget = binary.BigEndian.AppendUint64(budget, 0)
	qualRecordPut(t, f.s.qualNativeStore, []byte(sp223BudgetKey), budget)
	qualRecordPut(t, f.s.qualNativeStore, scopedExemptKey(), scopedExemptRecord(coords.Epoch, 0))
	_, err = f.s.Commit()
	require.NoError(t, err)
	f.reopen(t)

	limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	receipts, err := newSourceReceiptRecords(f.r.codec, limits, f.owner)
	require.NoError(t, err)
	sourceEffects, err := NewOpenEffects(ArgsOpenEffects{Accounts: f.r.codec.state.accounts,
		Marshaller: f.r.codec.marshaller, Hasher: f.r.codec.hasher, RecordBytes: f.r.codec.maxBytes})
	require.NoError(t, err)
	sourcePricing, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: sp279Old})})
	require.NoError(t, err)
	sourceFunding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: f.r.codec.state.accounts, Marshaller: f.r.codec.marshaller,
		Hasher: f.r.codec.hasher, Block: &sp223Block{hash: f.hash(f.w.Account.ExecutedHeader), header: f.w.Account.ExecutedHeader, epoch: coords.Epoch},
		Prices: sourcePricing, Limits: limits, RecordBytes: f.r.codec.maxBytes})
	require.NoError(t, err)
	// The direct-FT source record of this original, encoded by the existing
	// physical codec. Its effect identity selects the accumulator member and
	// funding binding the source owners write below.
	if domain == nil {
		domain = f.hash([]byte("claude-cov/direct-ft domain"))
	}
	recordLimits := directFTRecordLimits{recordBytes: 4096, amountBytes: 16}
	token := []byte("TOKEN-abcdef")
	sourceRecord := &directFTSourceRecord{identity: valueEffectIdentity{class: directFTKind, token: token},
		roles:  nativeValidation.NativeOriginalSourceFacts{OriginalHash: txHash, SourceShard: f.producer, Sender: sender, FeePayer: sender},
		origin: coords, destination: recipient, cebEpoch: 1, quantity: big.NewInt(1),
		nativePayloadDigest: f.hash([]byte("claude-cov/native payload digest")),
		priceIdentity:       sourceFunding.priceIdentity(directFTKind, sp279Old), receiptIdentity: txHash,
		destinationGas: sp279Old.Destination, successGas: sp279Old.Success, refundGas: sp279Old.Refund, completionGas: sp279Old.Completion}
	recordRaw, identity, err := encodeDirectFTSourceRecord(f.r.codec, domain, sourceRecord, recordLimits)
	require.NoError(t, err)
	sourceKey, err := directFTSourceRecordKey(f.r.codec, txHash)
	require.NoError(t, err)
	pending := SourceReceipt{OriginalHash: txHash, Payer: sender,
		RefundBeneficiary: make([]byte, len(core.SystemAccountAddress)), Source: coords, Updated: coords}
	require.NoError(t, f.owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		e := op.withWrite(f.owner, f.r.codec.state.accounts, func() error {
			system, err := f.r.codec.state.accounts.GetExistingAccount(core.SystemAccountAddress)
			if err != nil {
				return err
			}
			if err = system.(state.UserAccountHandler).SaveKeyValue(sourceKey, recordRaw); err != nil {
				return err
			}
			if err = f.r.codec.state.accounts.SaveAccount(system); err != nil {
				return err
			}
			if err := sourceEffects.Initialize(identity.token); err != nil {
				return err
			}
			if _, err := sourceFunding.Accept(identity.class, identity.effect, 1, sp279Total(sp279Old, 1)); err != nil {
				return err
			}
			return sourceEffects.Add(identity.token, identity.effect, identity.commitment)
		})
		if e != nil {
			return nil, e
		}
		if e := receipts.write(op, pending); e != nil {
			return nil, e
		}
		return []*vmcommon.VMOutput{{ReturnCode: vmcommon.Ok}}, nil
	}))
	roots, _, err := f.owner.Commit()
	require.NoError(t, err)
	require.Len(t, roots, 1)
	root := roots[0]
	h.ExecutionResults[0].BaseExecutionResult.RootHash = root
	argsForTrie, _ := qualContainmentArgs(t, f.s.backing)
	main, err := argsForTrie.Trie.Recreate(holders.NewDefaultRootHashesHolder(root))
	require.NoError(t, err)
	f.w.Account.AccountProof, _, err = main.GetProof(core.SystemAccountAddress)
	require.NoError(t, err)
	account, err := f.s.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	nativeData := account.(state.UserAccountHandler).DataTrie().(common.Trie)
	f.w.Account.DataProof, _, err = nativeData.GetProof(f.originKey)
	require.NoError(t, err)
	receiptKey, err := sourceReceiptKey(f.r.codec, txHash)
	require.NoError(t, err)
	memberKey, _, err := sourceEffects.member(identity.token, identity.effect, identity.commitment)
	require.NoError(t, err)
	fundingBinding, err := sourceFunding.binding(identity.class, identity.effect)
	require.NoError(t, err)
	fundingKey := append([]byte(carrierFundingPrefix), fundingBinding...)
	keys := map[string][]byte{"source": sourceKey, "member": memberKey, "funding": fundingKey, "receipt": receiptKey}
	records := map[string][]byte{}
	proofs := map[string]AccountItemWitness{}
	for name, key := range keys {
		nodes, _, e := nativeData.GetProof(key)
		require.NoError(t, e)
		proofs[name] = AccountItemWitness{AccountProof: f.w.Account.AccountProof, DataProof: nodes}
		value, _, e := account.(state.UserAccountHandler).RetrieveValue(key)
		require.NoError(t, e)
		require.NotEmpty(t, value)
		records[name] = value
	}
	require.Equal(t, recordRaw, records["source"])
	h.ExecutionResults[0].MiniBlockHeaders = []block.MiniBlockHeader{descriptor, resultDescriptor}
	f.w.Account.Header = f.encode(t, h)
	f.w.HeaderProof = f.proof(t, h, f.w.Account.Header)
	f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
	f.metas[0].ShardInfo[0].ShardMiniBlockHeaders = []block.MiniBlockHeader{descriptor, resultDescriptor}
	legacy := &block.MetaBlock{Nonce: 29, Round: 39, Epoch: 4, ChainID: []byte("unit-chain"), RandSeed: []byte{29}}
	f.metas[0].PrevHash = f.hash(f.encode(t, legacy))
	f.metas[0].PrevRandSeed = bytes.Clone(legacy.RandSeed)
	f.rechain(t)
	qualF4RecipientNativeProofs(t, f)
	b := &block.HeaderV3{}
	require.NoError(t, b.Unmarshal(f.w.Consumer))
	b.MiniBlockHeaders = []block.MiniBlockHeader{descriptor, resultDescriptor}
	b.MetaBlockHashes = nil
	for _, raw := range f.w.MetaHeaders {
		b.MetaBlockHashes = append(b.MetaBlockHashes, f.hash(raw))
	}
	bHash := f.hash(f.encode(t, b))

	source := &sp222Source{headers: map[string]data.HeaderHandler{}, proofs: map[string]data.HeaderProofHandler{}}
	hold := func(header data.HeaderHandler, proofRaw []byte) {
		t.Helper()
		hash := f.hash(f.encode(t, header))
		source.headers[string(hash)] = header
		if len(proofRaw) != 0 {
			p := &block.HeaderProof{}
			require.NoError(t, p.Unmarshal(proofRaw))
			source.proofs[string(hash)] = p
		}
	}
	hold(s, nil)
	hold(legacy, nil)
	for i, m := range f.metas {
		hold(m, f.w.MetaProofs[i])
	}
	hold(h, f.w.HeaderProof)
	basePools := pools.CreatePoolsHolder(3, f.consumer)
	t.Cleanup(func() { require.NoError(t, basePools.Close()) })
	// Size both LRU limits for the complete fixture, conservatively counting
	// shared nodes more than once. Keep the normal storage adapter and inbound
	// processor, without changing the shared test pool factory.
	nodeCount, nodeBytes := 1, 1
	for _, witness := range proofs {
		for _, nodes := range [][][]byte{witness.AccountProof, witness.DataProof} {
			for _, encoded := range nodes {
				node, e := trie.NewInterceptedTrieNode(encoded, f.r.codec.hasher)
				require.NoError(t, e)
				nodeCount++
				nodeBytes += node.SizeInBytes() + len(node.Hash())
			}
		}
	}
	trieCache, err := cache.NewCapacityLRU(nodeCount, int64(nodeBytes))
	require.NoError(t, err)
	trieNodes, err := storageunit.NewStorageCacherAdapter(trieCache, testscommon.NewMemDbMock(),
		factory.NewTrieNodeFactory(), &marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, trieNodes.Close()) })
	nativePools := &claudeCovRecipientPools{PoolsHolder: basePools, trieNodes: trieNodes}
	nativePools.MiniBlocks().Put(miniHash, mini, mini.Size())
	nativePools.Transactions().AddData(txHash, tx, tx.Size(), process.ShardCacherIdentifier(f.producer, f.consumer))
	nativePools.MiniBlocks().Put(resultMiniHash, resultMini, resultMini.Size())
	for _, scr := range []struct {
		hash []byte
		scr  *smartContractResult.SmartContractResult
	}{{terminalHash, terminal}, {strangerHash, stranger}} {
		nativePools.UnsignedTransactions().AddData(scr.hash, scr.scr, scr.scr.Size(), process.ShardCacherIdentifier(f.producer, f.consumer))
	}
	recipientStore := qualContainmentStore(t)
	proofFlags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	proofFlags.IsFlagEnabledInEpochCalled = func(core.EnableEpochFlag, uint32) bool { return false }
	args := ArgsFinalityImport{Accounts: recipientStore, Marshaller: f.reader.accounts.args.Marshaller, Hasher: f.reader.accounts.args.Hasher,
		SelfShardID: f.consumer, Source: source, Validator: f.reader.validator, Proofs: f.reader.proofs,
		Integrity: f.reader.integrity, Exclusions: f.reader.exclusions, MaxRecordBytes: 4096,
		Activation: func(uint32, uint64) error { return nil }, RecipientPools: nativePools, RecipientEvidenceBytes: 1 << 16,
		RecipientProofFlags: proofFlags, RecipientProofTrieDepth: 5}
	owner, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, owner.BeginBlock(b, bHash))
	codec, err := newRegistrationRecords(recipientStore, f.r.codec.marshaller, f.r.codec.hasher, f.r.codec.maxBytes)
	require.NoError(t, err)
	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: recipientStore, Marshaller: f.r.codec.marshaller,
		Hasher: f.r.codec.hasher, RecordBytes: f.r.codec.maxBytes})
	require.NoError(t, err)
	recipientPricing, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: sp279New})})
	require.NoError(t, err)
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: recipientStore, Marshaller: f.r.codec.marshaller,
		Hasher: f.r.codec.hasher, Block: &sp223Block{hash: bHash, header: f.encode(t, b), epoch: b.Epoch},
		Prices: recipientPricing, Limits: limits, RecordBytes: f.r.codec.maxBytes})
	require.NoError(t, err)
	return &claudeCovCanonicalRecipient{f: f, coord: coord, owner: owner, args: args, b: b, bHash: bHash, txHash: txHash, s: s,
		pools: nativePools, store: recipientStore, codec: codec, effects: effects, funding: funding, domain: domain,
		limits: recordLimits, keys: keys, records: records, proofs: proofs, terminal: terminal, stranger: stranger,
		terminalHash: terminalHash, strangerHash: strangerHash, source: source,
		sHash: f.hash(f.encode(t, s)), hHash: f.hash(f.encode(t, h))}
}

// hold places the committed source nodes of the named items in the
// recipient's native trie-node pool through the native inbound processor.
func (c *claudeCovCanonicalRecipient) hold(t *testing.T, names ...string) {
	t.Helper()
	inbound, err := nativeInterceptor.NewTrieNodesInterceptorProcessor(c.pools.TrieNodes())
	require.NoError(t, err)
	for _, name := range names {
		w := c.proofs[name]
		for _, nodes := range [][][]byte{w.AccountProof, w.DataProof} {
			for _, encoded := range nodes {
				node, e := trie.NewInterceptedTrieNode(bytes.Clone(encoded), c.f.r.codec.hasher)
				require.NoError(t, e)
				require.NoError(t, inbound.Validate(node, ""))
				_, e = inbound.Save(node, "", "", "")
				require.NoError(t, e)
			}
		}
	}
}

func (c *claudeCovCanonicalRecipient) original(t *testing.T) *recipientNativeOriginal {
	t.Helper()
	m, err := c.owner.readRecipientNativeOriginal(c.coord, c.f.producer, c.txHash)
	require.NoError(t, err)
	return m
}

func (c *claudeCovCanonicalRecipient) items(m *recipientNativeOriginal, codec *registrationRecords, domain []byte,
	effects *OpenEffects, funding *CarrierFunding) (*recipientSourceEffectBinding, error) {
	return c.owner.readRecipientDirectFTItemsFromHeldTrie(m, codec, domain, c.limits, effects, funding)
}

// The actual original's held-trie acquisition reads the four protected
// items of its direct-FT source effect from the same committed S, each only
// once its genuine source nodes are held natively. Each missing item refuses
// the whole acquisition; nothing is written on the recipient.
func TestQualClaudeCovRecipientHeldDirectFTItems(t *testing.T) {
	c := newClaudeCovCanonicalRecipient(t)
	root, journal := qualSP224State(t, c.store)
	for _, step := range []struct {
		hold string
		want error
	}{{"", ErrInvalidAccountWitness}, {"source", ErrInvalidAccountWitness}, {"member", ErrInvalidAccountWitness},
		{"funding", ErrInvalidAccountWitness}} {
		if step.hold != "" {
			c.hold(t, step.hold)
		}
		m := c.original(t)
		before := m.effectProofBytes
		got, err := c.items(m, c.codec, c.domain, c.effects, c.funding)
		// The native trie reports the missing held node by message only.
		require.ErrorContains(t, err, step.want.Error(), step.hold)
		require.Nil(t, got)
		// A refused traversal still consumes its bounded allowance.
		require.Less(t, m.effectProofBytes, before)
	}
	c.hold(t, "receipt")
	// Check actual cache residency (not the backing store) before acquisition.
	for name, witness := range c.proofs {
		for _, nodes := range [][][]byte{witness.AccountProof, witness.DataProof} {
			for _, encoded := range nodes {
				hash := c.f.hash(encoded)
				held, ok := c.pools.TrieNodes().Peek(hash)
				require.True(t, ok, "fixture proof node not resident: %s %x", name, hash)
				require.IsType(t, &trie.InterceptedTrieNode{}, held)
				require.Equal(t, encoded, held.(*trie.InterceptedTrieNode).GetSerialized(), name)
			}
		}
	}
	m := c.original(t)
	got, err := c.items(m, c.codec, c.domain, c.effects, c.funding)
	require.NoError(t, err)
	for name, item := range map[string]*recipientSourceItem{"source": got.item, "member": got.member,
		"funding": got.funding, "receipt": got.receipt} {
		require.Equal(t, c.keys[name], item.key, name)
		require.Equal(t, c.records[name], item.record, name)
		require.Equal(t, core.SystemAccountAddress, item.account, name)
		require.Same(t, m, item.membership, name)
	}
	require.Equal(t, c.limits, got.physicalLimits)
	require.Nil(t, got.record)

	// Single-change refusals with every item held.
	other := sha256.NewSha256()
	otherFunding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: c.store, Marshaller: c.f.r.codec.marshaller,
		Hasher: other, Block: c.funding.args.Block, Prices: c.funding.args.Prices, Limits: c.funding.args.Limits,
		RecordBytes: c.f.r.codec.maxBytes})
	require.NoError(t, err)
	for _, tc := range []struct {
		name string
		call func(m *recipientNativeOriginal) (*recipientSourceEffectBinding, error)
	}{
		{"other-domain", func(m *recipientNativeOriginal) (*recipientSourceEffectBinding, error) {
			return c.items(m, c.codec, c.f.hash([]byte("claude-cov/other domain")), c.effects, c.funding)
		}},
		{"amount-over-limit", func(m *recipientNativeOriginal) (*recipientSourceEffectBinding, error) {
			return c.owner.readRecipientDirectFTItemsFromHeldTrie(m, c.codec, c.domain, directFTRecordLimits{recordBytes: 64, amountBytes: 1},
				c.effects, c.funding)
		}},
		{"other-funding-binding", func(m *recipientNativeOriginal) (*recipientSourceEffectBinding, error) {
			return c.items(m, c.codec, c.domain, c.effects, otherFunding)
		}},
		{"other-source-root", func(m *recipientNativeOriginal) (*recipientSourceEffectBinding, error) {
			m.root = c.f.hash([]byte("claude-cov/other root"))
			return c.items(m, c.codec, c.domain, c.effects, c.funding)
		}},
		{"other-executed-coordinates", func(m *recipientNativeOriginal) (*recipientSourceEffectBinding, error) {
			projection := *m.projection
			executed := *c.s
			executed.Round++
			projection.executedHeader = &executed
			m.projection = &projection
			return c.items(m, c.codec, c.domain, c.effects, c.funding)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.call(c.original(t))
			require.ErrorIs(t, err, ErrFinalityImport)
			require.Nil(t, got)
		})
	}
	after, afterJournal := qualSP224State(t, c.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// A producer result in the native SmartContractResultBlock that carries a
// direct-FT terminal name acquires native terminal membership at its exact
// S coordinates, and is current only at this executing B. A result whose
// sender is not in the producer shard is refused.
func TestQualClaudeCovRecipientNativeDirectFTTerminalMembership(t *testing.T) {
	c := newClaudeCovCanonicalRecipient(t)
	terminal, err := c.owner.readRecipientNativeDirectFTTerminal(c.coord, c.f.producer, c.terminalHash)
	require.NoError(t, err)
	require.Same(t, c.owner, terminal.owner)
	require.Equal(t, c.terminal, terminal.result)
	require.Equal(t, receiptCoordinatesOf(c.s), terminal.destination)
	require.Equal(t, c.f.encode(t, c.terminal), terminal.member.memberRaw)
	require.Equal(t, c.bHash, terminal.member.consumerHash)
	require.Equal(t, int32(1), terminal.member.miniIndex)
	require.Zero(t, terminal.member.memberIndex)

	stranger, err := c.owner.readRecipientNativeDirectFTTerminal(c.coord, c.f.producer, c.strangerHash)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, stranger)

	current := receiptCoordinatesOf(c.b)
	require.NoError(t, c.owner.currentNativeDirectFTTerminal(terminal, current))
	other := current
	other.Round++
	require.ErrorIs(t, c.owner.currentNativeDirectFTTerminal(terminal, other), ErrFinalityImport)
	moved := *terminal
	moved.destination.Nonce++
	require.ErrorIs(t, c.owner.currentNativeDirectFTTerminal(&moved, current), ErrFinalityImport)

	// Only the two native member kinds have membership.
	c.owner.mut.Lock()
	member, err := c.owner.readRecipientNativeMemberLocked(c.coord, c.f.producer, c.terminalHash, block.PeerBlock)
	c.owner.mut.Unlock()
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, member)

	c.owner.EndBlock(false)
	require.ErrorIs(t, c.owner.currentNativeDirectFTTerminal(terminal, current), ErrFinalityImport)
}

func (c *claudeCovCanonicalRecipient) ownerAt(t *testing.T, limit int, b *block.HeaderV3) *FinalityImport {
	t.Helper()
	args := c.args
	args.RecipientEvidenceBytes = limit
	owner, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, owner.BeginBlock(b, c.f.hash(c.f.encode(t, b))))
	t.Cleanup(func() { owner.EndBlock(false) })
	return owner
}

// The canonical original membership fits exactly its measured evidence
// bound and is refused under every smaller deployment bound, whichever
// native retrieval or proof the bound stops. A B whose meta references are
// absent, exceed the native shard-block maximum or do not reach the source
// projection has no membership.
func TestQualClaudeCovRecipientNativeMemberBounds(t *testing.T) {
	c := newClaudeCovCanonicalRecipient(t)
	root, journal := qualSP224State(t, c.store)
	measured := c.original(t)
	exact := c.args.RecipientEvidenceBytes - measured.effectProofBytes
	at := c.ownerAt(t, exact, c.b)
	m, err := at.readRecipientNativeOriginal(c.coord, c.f.producer, c.txHash)
	require.NoError(t, err)
	require.Zero(t, m.effectProofBytes)
	require.Equal(t, measured.root, m.root)
	for limit := exact - 1; limit > 0; limit-- {
		under := c.ownerAt(t, limit, c.b)
		got, e := under.readRecipientNativeOriginal(c.coord, c.f.producer, c.txHash)
		require.Error(t, e, limit)
		require.Nil(t, got, limit)
		under.EndBlock(false)
	}
	for name, refs := range map[string][][]byte{"no-meta-reference": nil,
		"meta-reference-without-source": c.b.MetaBlockHashes[len(c.b.MetaBlockHashes)-1:],
		"over-native-maximum": func() [][]byte {
			refs := make([][]byte, process.MaxMetaHeadersAllowedInOneShardBlock+1)
			for i := range refs {
				refs[i] = c.f.hash([]byte{byte(i)})
			}
			return refs
		}()} {
		b := *c.b
		b.MetaBlockHashes = refs
		got, e := c.ownerAt(t, c.args.RecipientEvidenceBytes, &b).readRecipientNativeOriginal(c.coord, c.f.producer, c.txHash)
		require.ErrorIs(t, e, ErrFinalityImport, name)
		require.Nil(t, got, name)
	}
	// Native headers the bound would admit but the native source does not
	// hold, or holds without an acceptable proof, are not membership.
	for _, tc := range []struct {
		name, want string
		change     func(*sp222Source)
	}{
		{"executed-source-unavailable", "header not held", func(s *sp222Source) { delete(s.headers, string(c.sHash)) }},
		{"carrying-header-unavailable", "header not held", func(s *sp222Source) { delete(s.headers, string(c.hHash)) }},
		{"carrying-proof-unavailable", "proof not held", func(s *sp222Source) { delete(s.proofs, string(c.hHash)) }},
		{"carrying-proof-not-verified", "", func(s *sp222Source) {
			proof := *s.proofs[string(c.hHash)].(*block.HeaderProof)
			proof.AggregatedSignature = bytes.Clone(proof.AggregatedSignature)
			proof.AggregatedSignature[0] ^= 0xff
			s.proofs[string(c.hHash)] = &proof
		}},
	} {
		source := &sp222Source{headers: map[string]data.HeaderHandler{}, proofs: map[string]data.HeaderProofHandler{}}
		for k, v := range c.source.headers {
			source.headers[k] = v
		}
		for k, v := range c.source.proofs {
			source.proofs[k] = v
		}
		tc.change(source)
		args := c.args
		args.Source = source
		owner, e := NewFinalityImport(args)
		require.NoError(t, e)
		require.NoError(t, owner.BeginBlock(c.b, c.bHash))
		got, e := owner.readRecipientNativeOriginal(c.coord, c.f.producer, c.txHash)
		require.Error(t, e, tc.name)
		if tc.want != "" {
			require.ErrorContains(t, e, tc.want, tc.name)
		}
		require.Nil(t, got, tc.name)
		owner.EndBlock(false)
	}
	after, afterJournal := qualSP224State(t, c.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// The same-S verifier returns a protected item only for its own genuine
// native proof under the membership's authenticated root and allowance.
// A refused proof consumes the bounded allowance it was charged.
func TestQualClaudeCovRecipientSourceItemProofs(t *testing.T) {
	c := newClaudeCovCanonicalRecipient(t)
	root, journal := qualSP224State(t, c.store)
	receipt := c.proofs["receipt"]
	m := c.original(t)
	item, err := c.owner.readRecipientSourceItem(m, core.SystemAccountAddress, c.keys["receipt"], receipt)
	require.NoError(t, err)
	require.Equal(t, c.records["receipt"], item.record)

	// Allowance that admits the proof's node counts but not its bytes.
	measured := c.original(t)
	exact := c.args.RecipientEvidenceBytes - measured.effectProofBytes
	short := exact + len(core.SystemAccountAddress) + len(c.keys["receipt"]) + len(receipt.AccountProof) + len(receipt.DataProof)
	under := c.ownerAt(t, short, c.b)
	limited, err := under.readRecipientNativeOriginal(c.coord, c.f.producer, c.txHash)
	require.NoError(t, err)
	got, err := under.readRecipientSourceItem(limited, core.SystemAccountAddress, c.keys["receipt"], receipt)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, got)
	require.Equal(t, short-exact, limited.effectProofBytes)

	other := c.original(t)
	other.root = c.f.hash([]byte("claude-cov/other root"))
	before := other.effectProofBytes
	got, err = c.owner.readRecipientSourceItem(other, core.SystemAccountAddress, c.keys["receipt"], receipt)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, got)
	require.Less(t, other.effectProofBytes, before)

	// A genuine proof of another item does not prove this key.
	wrong := c.original(t)
	got, err = c.owner.readRecipientSourceItem(wrong, core.SystemAccountAddress, c.keys["receipt"], c.proofs["member"])
	require.Error(t, err)
	require.Nil(t, got)

	after, afterJournal := qualSP224State(t, c.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
