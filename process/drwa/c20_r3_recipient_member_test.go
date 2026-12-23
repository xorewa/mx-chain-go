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
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/trie/factory"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// C20 (independent R3 check, TEST ONLY, scratch worktree). A copy of the
// standing canonical recipient fixture (newClaudeCovCanonicalRecipientFor)
// with one hook: mutateH edits the producer's carrying header H after the
// fixture has set its execution result and before H is encoded and signed
// with the fixture's native BLS validators. Nothing else differs.
func c20CanonicalRecipientWithH(t *testing.T, mutateH func(*block.HeaderV3)) *claudeCovCanonicalRecipient {
	t.Helper()
	var recipient, domain []byte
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
	mutateH(h)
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

// readRecipientNativeMemberLocked (nativeRecipientOriginal.go:78) takes the
// execution root, root size and carrier count of S from H's own execution
// result. Nothing before lines 167-177 binds those fields of a signed H:
// recipientSourceCarrier (403-432) matches only the result's header hash and
// readLegacyContext (canonicalResult.go:256-370) binds H's proposal and S's
// notarization in M, not H's result. Each H below is otherwise the genuine
// one, signed by the same validators; the member read refuses it, writes
// nothing and keeps the deterministic class.
func TestC20R3RecipientMemberRefusesMalformedCarrierResult(t *testing.T) {
	control := c20CanonicalRecipientWithH(t, func(*block.HeaderV3) {})
	_, err := control.owner.readRecipientNativeOriginal(control.coord, control.f.producer, control.txHash)
	require.NoError(t, err, "control: the unmodified hook keeps the genuine member")

	for _, tc := range []struct {
		name    string
		mutate  func(*block.HeaderV3)
		witness bool
	}{
		// 167-170: the result for S names another nonce of S.
		{"result names another S nonce", func(h *block.HeaderV3) {
			h.ExecutionResults[0].BaseExecutionResult.HeaderNonce++
		}, true},
		// 171-173: the result for S carries a root that is not a hash.
		{"result root is not a hash", func(h *block.HeaderV3) {
			r := h.ExecutionResults[0].BaseExecutionResult
			r.RootHash = r.RootHash[:len(r.RootHash)-1]
		}, false},
		// 174-177: the result's miniblock list does not carry this
		// miniblock at the position M notarizes it.
		{"result omits the notarized miniblock", func(h *block.HeaderV3) {
			mbs := h.ExecutionResults[0].MiniBlockHeaders
			h.ExecutionResults[0].MiniBlockHeaders = []block.MiniBlockHeader{mbs[1], mbs[0]}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := c20CanonicalRecipientWithH(t, tc.mutate)
			root, journal := qualSP224State(t, c.store)
			got, e := c.owner.readRecipientNativeOriginal(c.coord, c.f.producer, c.txHash)
			require.Nil(t, got)
			require.ErrorIs(t, e, ErrFinalityImport)
			if tc.witness {
				require.ErrorIs(t, e, ErrInvalidAccountWitness)
			} else {
				require.Same(t, ErrFinalityImport, e)
			}
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e))
			after, afterJournal := qualSP224State(t, c.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}
