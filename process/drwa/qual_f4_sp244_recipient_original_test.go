package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-crypto-go/signing/mcl"
	llsig "github.com/multiversx/mx-chain-crypto-go/signing/mcl/multisig"
	blsSingle "github.com/multiversx/mx-chain-crypto-go/signing/mcl/singlesig"
	"github.com/multiversx/mx-chain-crypto-go/signing/multisig"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/headerCheck"
	nativeInterceptor "github.com/multiversx/mx-chain-go/process/interceptors/processor"
	"github.com/multiversx/mx-chain-go/process/mock"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMocks "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/cryptoMocks"
	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/genericMocks"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Use the standing native header relation fixture, real native BLS proof
// verifier and synthetic validator rosters, actual recipient pools, importer
// and a normal signed original.
// This proves native membership acquisition only, never a source operation,
// holder authority, current clearance or paid destination application.
func TestQualF4SP244RecipientAcquiresCanonicalOriginalFromNativePools(t *testing.T) {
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
	_, recipient := keyAt(f.consumer)
	guardianKey, guardian := keyAt(f.producer)
	relayerKey, relayer := keyAt(f.producer)
	require.False(t, bytes.Equal(sender, guardian))
	require.False(t, bytes.Equal(sender, relayer))
	require.False(t, bytes.Equal(guardian, relayer))
	tx := &transaction.Transaction{Value: big.NewInt(0), SndAddr: sender, RcvAddr: recipient,
		Data: []byte("ESDTTransfer@544f4b454e2d616263646566@01"), GasLimit: 120000, GasPrice: 1000000000,
		ChainID: []byte("unit-chain"), Version: core.InitialVersionOfTransaction + 1,
		Options: transaction.MaskGuardedTransaction, GuardianAddr: guardian, RelayerAddr: relayer}
	sign := func(key crypto.PrivateKey) []byte {
		t.Helper()
		msg, e := tx.GetDataForSigning(qualNativeHexConverter, &marshal.JsonMarshalizer{}, f.r.codec.hasher)
		require.NoError(t, e)
		sig, e := (&singlesig.Ed25519Signer{}).Sign(key, msg)
		require.NoError(t, e)
		return sig
	}
	tx.Signature, tx.GuardianSignature, tx.RelayerSignature = sign(senderKey), sign(guardianKey), sign(relayerKey)
	txHash := f.hash(f.encode(t, tx))
	mini := &block.MiniBlock{Type: block.TxBlock, SenderShardID: f.producer, ReceiverShardID: f.consumer, TxHashes: [][]byte{txHash}}
	miniHash := f.hash(f.encode(t, mini))
	descriptor := block.MiniBlockHeader{Hash: miniHash, TxCount: 1, Type: block.TxBlock, SenderShardID: f.producer, ReceiverShardID: f.consumer}
	// A normal ordinary-token original produces an actual native SCR in
	// the standing in-memory native processor. It is not a protected
	// terminal, and membership must not turn it into one.
	ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body)
	producerCoord, e := sharding.NewMultiShardCoordinator(3, f.producer)
	require.NoError(t, e)
	ordinary, e := qualNativeContext(ec.EnableEpochs, producerCoord, 0.5)
	require.NoError(t, e)
	t.Cleanup(ordinary.Close)
	ordinary.EpochNotifier.CheckEpoch(&block.Header{Epoch: 600})
	a, e := ordinary.Accounts.LoadAccount(sender)
	require.NoError(t, e)
	holder := a.(state.UserAccountHandler)
	require.NoError(t, holder.AddToBalance(big.NewInt(100000000)))
	token := []byte("TOKEN-abcdef")
	encodedBalance, e := ordinary.Marshalizer.Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(20)})
	require.NoError(t, e)
	require.NoError(t, holder.SaveKeyValue(append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...), encodedBalance))
	require.NoError(t, ordinary.Accounts.SaveAccount(holder))
	ordinaryTx := qualNativeCreateTransaction(0, big.NewInt(0), sender, sender, 10*ordinary.EconomicsData.MinGasPrice(), 0,
		[]byte(fmt.Sprintf("MultiESDTNFTTransfer@%x@01@%x@00@04", recipient, token)))
	ordinaryTx.Version, ordinaryTx.ChainID = core.InitialVersionOfTransaction, []byte("T")
	ordinaryTx.GasLimit = ordinary.EconomicsData.ComputeGasLimit(ordinaryTx) + 2*ordinary.GasSchedule.LatestGasSchedule()["BuiltInCost"]["ESDTTransfer"]
	msg, e := ordinaryTx.GetDataForSigning(qualNativeHexConverter, &marshal.JsonMarshalizer{}, f.r.codec.hasher)
	require.NoError(t, e)
	ordinaryTx.Signature, e = (&singlesig.Ed25519Signer{}).Sign(senderKey, msg)
	require.NoError(t, e)
	code, e := ordinary.TxProcessor.ProcessTransaction(ordinaryTx)
	require.NoError(t, e)
	require.Equal(t, vmcommon.Ok, code)
	// The existing local native TransactionUnit owns retained original
	// bytes. This normal signed original is not a protected value effect;
	// neither a point-read nor availability here is historical retention.
	localStore := qualSP224BlockInitStore()
	t.Cleanup(func() { _ = localStore.CloseAll() })
	originalRaw := f.encode(t, ordinaryTx)
	originalHash := f.hash(originalRaw)
	localSource := nativeValidation.NativeValidationSource{ProtoMarshalizer: f.r.codec.marshaller, Hasher: f.r.codec.hasher}
	unavailableOriginal, e := readNativeDirectFTOriginalBytes(localStore, localSource, 600, originalHash, len(originalRaw))
	require.Error(t, e)
	require.Nil(t, unavailableOriginal)
	require.NoError(t, localStore.Put(dataRetriever.TransactionUnit, originalHash, originalRaw))
	retainedOriginal, e := readNativeDirectFTOriginalBytes(localStore, localSource, 600, originalHash, len(originalRaw))
	require.NoError(t, e)
	require.Equal(t, originalRaw, f.encode(t, retainedOriginal))
	var delivery *smartContractResult.SmartContractResult
	for _, item := range ordinary.GetIntermediateTransactions(t) {
		if scr, ok := item.(*smartContractResult.SmartContractResult); ok && bytes.Equal(scr.RcvAddr, recipient) {
			require.Nil(t, delivery)
			delivery = scr
		}
	}
	require.NotNil(t, delivery)
	deliveryRaw := f.encode(t, delivery)
	deliveryHash := f.hash(deliveryRaw)
	resultMini := &block.MiniBlock{Type: block.SmartContractResultBlock, SenderShardID: f.producer,
		ReceiverShardID: f.consumer, TxHashes: [][]byte{deliveryHash}}
	resultMiniHash := f.hash(f.encode(t, resultMini))
	resultDescriptor := block.MiniBlockHeader{Hash: resultMiniHash, TxCount: 1, Type: block.SmartContractResultBlock,
		SenderShardID: f.producer, ReceiverShardID: f.consumer}
	s, h := &block.HeaderV3{}, &block.HeaderV3{}
	require.NoError(t, s.Unmarshal(f.w.Account.ExecutedHeader))
	require.NoError(t, h.Unmarshal(f.w.Account.Header))
	// Independently exercise the actual original-scoped accounting writer
	// and source trie. This is a receipt component fixture, not an admitted
	// value effect, source policy or proof of destination application.
	coords := receiptCoordinatesOf(s)
	// Use the standing SP2-79 native accounting fixture's provisioned
	// retained-budget format; a missing budget correctly prevents the write.
	budget := binary.BigEndian.AppendUint64(nil, 2)
	budget = binary.BigEndian.AppendUint64(budget, uint64(len(sp223BudgetKey)+32+len(scopedExemptKey())+scopedExemptRecordBytes))
	budget = binary.BigEndian.AppendUint64(budget, uint64(coords.Epoch))
	budget = binary.BigEndian.AppendUint64(budget, 0)
	qualRecordPut(t, f.s.qualNativeStore, []byte(sp223BudgetKey), budget)
	qualRecordPut(t, f.s.qualNativeStore, scopedExemptKey(), scopedExemptRecord(coords.Epoch, 0))
	_, err = f.s.Commit()
	require.NoError(t, err)
	f.reopen(t)
	pending := SourceReceipt{OriginalHash: txHash, Payer: relayer,
		RefundBeneficiary: make([]byte, len(core.SystemAccountAddress)), Source: coords, Updated: coords}
	limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	receipts, err := newSourceReceiptRecords(f.r.codec, limits, f.owner)
	require.NoError(t, err)
	// The separately existing funding and accumulator owners write actual
	// native accounting component records. Their test-only identity does not
	// stand in for the not-yet-joined P1 codec, a regulated debit or admission.
	identity := valueEffectIdentity{"DIRECT_TRANSFER", []byte("TOKEN-abcdef"), f.hash([]byte("accounting component effect")), f.hash([]byte("accounting component commitment"))}
	sourceEffects, err := NewOpenEffects(ArgsOpenEffects{Accounts: f.r.codec.state.accounts,
		Marshaller: f.r.codec.marshaller, Hasher: f.r.codec.hasher, RecordBytes: f.r.codec.maxBytes})
	require.NoError(t, err)
	sourcePricing, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{identity.class: sp279Old})})
	require.NoError(t, err)
	sourceFunding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: f.r.codec.state.accounts, Marshaller: f.r.codec.marshaller,
		Hasher: f.r.codec.hasher, Block: &sp223Block{hash: f.hash(f.w.Account.ExecutedHeader), header: f.w.Account.ExecutedHeader, epoch: coords.Epoch},
		Prices: sourcePricing, Limits: limits, RecordBytes: f.r.codec.maxBytes})
	require.NoError(t, err)
	var reservation *CarrierReservation
	require.NoError(t, f.owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		e := op.withWrite(f.owner, f.r.codec.state.accounts, func() error {
			if err := sourceEffects.Initialize(identity.token); err != nil {
				return err
			}
			var err error
			reservation, err = sourceFunding.Accept(identity.class, identity.effect, 1, sp279Total(sp279Old, 1))
			if err != nil {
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
	receiptNodes, _, err := nativeData.GetProof(receiptKey)
	require.NoError(t, err)
	receiptProof := AccountItemWitness{AccountProof: f.w.Account.AccountProof, DataProof: receiptNodes}
	memberKey, _, err := sourceEffects.member(identity.token, identity.effect, identity.commitment)
	require.NoError(t, err)
	fundingBinding, err := sourceFunding.binding(identity.class, identity.effect)
	require.NoError(t, err)
	fundingKey := append([]byte(carrierFundingPrefix), fundingBinding...)
	memberNodes, _, err := nativeData.GetProof(memberKey)
	require.NoError(t, err)
	fundingNodes, _, err := nativeData.GetProof(fundingKey)
	require.NoError(t, err)
	memberProof := AccountItemWitness{AccountProof: f.w.Account.AccountProof, DataProof: memberNodes}
	fundingProof := AccountItemWitness{AccountProof: f.w.Account.AccountProof, DataProof: fundingNodes}
	h.ExecutionResults[0].MiniBlockHeaders = []block.MiniBlockHeader{descriptor, resultDescriptor}
	f.w.Account.Header = f.encode(t, h)
	f.w.HeaderProof = f.proof(t, h, f.w.Account.Header)
	// The existing source-local native historical acquisition owner can
	// retrieve these committed records from the actual source store. This
	// does not establish a cross-shard transport or a remote provider.
	// The recipient never takes source headers from the supplied proof.
	for _, protected := range []struct {
		key   []byte
		proof *AccountItemWitness
	}{{receiptKey, &receiptProof}, {memberKey, &memberProof}, {fundingKey, &fundingProof}} {
		captured, err := f.reader.accounts.BuildNativeWitness(f.s, f.hash(f.w.Account.Header), f.producer,
			core.SystemAccountAddress, protected.key, AccountItemWitness{Header: f.w.Account.Header, ExecutedHeader: f.w.Account.ExecutedHeader}, 1<<20)
		require.NoError(t, err)
		require.Equal(t, protected.proof.AccountProof, captured.AccountProof)
		require.Equal(t, protected.proof.DataProof, captured.DataProof)
		*protected.proof = AccountItemWitness{AccountProof: captured.AccountProof, DataProof: captured.DataProof}
	}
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
	// The actual native H dependency becomes available only later.
	nativePools := newClaudeCovHeldPools(t, pools.CreatePoolsHolder(3, f.consumer))
	t.Cleanup(func() { require.NoError(t, nativePools.Close()) })
	recipientStore := qualContainmentStore(t)
	var proofEpochs []uint32
	proofFlags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	proofFlags.IsFlagEnabledInEpochCalled = func(_ core.EnableEpochFlag, epoch uint32) bool {
		proofEpochs = append(proofEpochs, epoch)
		return false // the source fixture's native trie flags
	}
	args := ArgsFinalityImport{Accounts: recipientStore, Marshaller: f.reader.accounts.args.Marshaller, Hasher: f.reader.accounts.args.Hasher,
		SelfShardID: f.consumer, Source: source, Validator: f.reader.validator, Proofs: f.reader.proofs,
		Integrity: f.reader.integrity, Exclusions: f.reader.exclusions, MaxRecordBytes: 4096,
		Activation: func(uint32, uint64) error { return nil }, RecipientPools: nativePools, RecipientEvidenceBytes: 1 << 16,
		RecipientProofFlags: proofFlags, RecipientProofTrieDepth: 5}
	owner, err := NewFinalityImport(args)
	require.NoError(t, err)
	got, err := owner.readRecipientNativeOriginal(coord, f.producer, txHash)
	require.Error(t, err)
	require.Nil(t, got)
	require.NoError(t, owner.BeginBlock(b, bHash))
	rootBefore, err := recipientStore.RootHash()
	require.NoError(t, err)
	journalBefore := recipientStore.JournalLen()

	// The native recipient pool must actually hold the original miniblock.
	got, err = owner.readRecipientNativeOriginal(coord, f.producer, txHash)
	require.Error(t, err)
	require.Nil(t, got)
	nativePools.MiniBlocks().Put(miniHash, mini, mini.Size())
	// Body alone is not original membership; an unavailable transaction
	// is neither admission nor canonical absence.
	got, err = owner.readRecipientNativeOriginal(coord, f.producer, txHash)
	require.Error(t, err)
	require.Nil(t, got)
	nativePools.Transactions().AddData(txHash, tx, tx.Size(), process.ShardCacherIdentifier(f.producer, f.consumer))
	got, err = owner.readRecipientNativeOriginal(coord, f.producer, txHash)
	require.Error(t, err)
	require.Nil(t, got)
	hold(h, f.w.HeaderProof)
	got, err = owner.readRecipientNativeOriginal(coord, f.producer, txHash)
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, tx, got.original)
	require.Equal(t, txHash, got.originalHash)
	require.Equal(t, f.hash(f.w.Account.ExecutedHeader), got.origin)
	require.Equal(t, h.ExecutionResults[0].BaseExecutionResult.RootHash, got.root)
	require.Equal(t, bHash, got.consumerHash)
	require.Equal(t, miniHash, got.miniBlockHash)
	require.Equal(t, f.producer, got.producer)
	require.Equal(t, f.consumer, got.consumer)
	require.Zero(t, got.miniBlockIndex)
	require.Zero(t, got.transactionIndex)
	// Actual native unsigned pool acquisition shares the canonical
	// membership reader. The original's existing index remains unchanged.
	nativePools.MiniBlocks().Put(resultMiniHash, resultMini, resultMini.Size())
	nativePools.UnsignedTransactions().AddData(deliveryHash, delivery, delivery.Size(), process.ShardCacherIdentifier(f.producer, f.consumer))
	owner.mut.Lock()
	resultMember, resultErr := owner.readRecipientNativeMemberLocked(coord, f.producer, deliveryHash, block.SmartContractResultBlock)
	owner.mut.Unlock()
	require.NoError(t, resultErr)
	require.Equal(t, deliveryRaw, resultMember.memberRaw)
	require.Equal(t, got.origin, resultMember.origin)
	require.Equal(t, got.root, resultMember.root)
	require.Equal(t, got.consumerHash, resultMember.consumerHash)
	require.Equal(t, int32(1), resultMember.miniIndex)
	require.Zero(t, resultMember.memberIndex)
	terminal, resultErr := owner.readRecipientNativeDirectFTTerminal(coord, f.producer, deliveryHash)
	require.ErrorIs(t, resultErr, ErrFinalityImport)
	require.Nil(t, terminal)
	// This is an existing protected source item from the real source trie,
	// not an invented value effect. Its native proofs must read against
	// the very same authenticated source root selected by membership.
	proof := AccountItemWitness{AccountProof: f.w.Account.AccountProof, DataProof: f.w.Account.DataProof}
	unavailable, err := owner.readRecipientSourceItem(got, core.SystemAccountAddress, f.originKey, AccountItemWitness{})
	require.Error(t, err)
	require.Empty(t, unavailable)
	remainingBeforeProof := got.effectProofBytes
	item, err := owner.readRecipientSourceItem(got, core.SystemAccountAddress, f.originKey, proof)
	require.NoError(t, err)
	require.Equal(t, f.expected, item.record)
	actualProofBytes, err := registryProofBytes(proof, remainingBeforeProof)
	require.NoError(t, err)
	require.Equal(t, remainingBeforeProof-len(core.SystemAccountAddress)-len(f.originKey)-actualProofBytes, got.effectProofBytes)
	// An ordinary read with an absent key or incomplete proof must not
	// return any of the retained component records. Reacquire the actual
	// membership each time so allowance consumption is operation-local.
	for _, specimen := range []struct {
		account, key []byte
		witness      AccountItemWitness
	}{
		{nil, f.originKey, proof},
		{core.SystemAccountAddress, nil, proof},
		{core.SystemAccountAddress, f.originKey, AccountItemWitness{AccountProof: proof.AccountProof}},
		{core.SystemAccountAddress, f.originKey, AccountItemWitness{DataProof: proof.DataProof}},
	} {
		reading, e := owner.readRecipientNativeOriginal(coord, f.producer, txHash)
		require.NoError(t, e)
		remaining := reading.effectProofBytes
		actual, e := owner.readRecipientSourceItem(reading, specimen.account, specimen.key, specimen.witness)
		require.Error(t, e)
		require.Nil(t, actual)
		require.Equal(t, remaining, reading.effectProofBytes)
	}
	// A second genuine source item at the same finalized S can establish
	// the exact original accounting receipt and relay payer, not authority.
	receiptItem, err := owner.readRecipientSourceItem(got, core.SystemAccountAddress, receiptKey, receiptProof)
	require.NoError(t, err)
	require.True(t, got.bindsPendingSourceReceipt(f.r.codec, receiptItem, relayer))
	require.False(t, got.bindsPendingSourceReceipt(f.r.codec, receiptItem, sender))
	require.False(t, got.bindsPendingSourceReceipt(f.r.codec, item, relayer))

	// Both remaining accounting records come from the same actual committed S.
	// The recipient's live prices are different from the retained source
	// prices. The recipient guard must use the proved retained record only.
	memberItem, err := owner.readRecipientSourceItem(got, core.SystemAccountAddress, memberKey, memberProof)
	require.NoError(t, err)
	fundingItem, err := owner.readRecipientSourceItem(got, core.SystemAccountAddress, fundingKey, fundingProof)
	require.NoError(t, err)

	// Owner208: consume genuinely held native content from the recipient's
	// actual trie-node pool, not a supplied proof or remote-source account.
	// The source records above are real component accounting at S; this
	// fixture does not claim an admitted P1 source debit or remote delivery.
	heldMembership, err := owner.readRecipientNativeOriginal(coord, f.producer, txHash)
	require.NoError(t, err)
	readHeld := func(membership *recipientNativeOriginal, key []byte) (*recipientSourceItem, error) {
		owner.mut.Lock()
		defer owner.mut.Unlock()
		return owner.readRecipientFreshSourceItemFromHeldTrieLocked(membership, key)
	}
	unavailableHeld, err := readHeld(heldMembership, receiptKey)
	require.Error(t, err)
	require.Nil(t, unavailableHeld)
	// Use the native inbound trie-node processor with the actual committed
	// source nodes. No network, request or artificial proof is produced.
	inbound, err := nativeInterceptor.NewTrieNodesInterceptorProcessor(nativePools.TrieNodes())
	require.NoError(t, err)
	for _, w := range []AccountItemWitness{receiptProof, memberProof, fundingProof} {
		for _, nodes := range [][][]byte{w.AccountProof, w.DataProof} {
			for _, encoded := range nodes {
				node, e := trie.NewInterceptedTrieNode(bytes.Clone(encoded), f.r.codec.hasher)
				require.NoError(t, e)
				require.NoError(t, inbound.Validate(node, ""))
				saved, e := inbound.Save(node, "", "", "")
				require.NoError(t, e)
				require.True(t, saved)
			}
		}
	}
	// The sized native adapter must hold every inserted node simultaneously
	// before the read. A backing-store entry alone is not held evidence.
	for _, w := range []AccountItemWitness{receiptProof, memberProof, fundingProof} {
		for _, nodes := range [][][]byte{w.AccountProof, w.DataProof} {
			for _, encoded := range nodes {
				_, ok := nativePools.TrieNodes().Peek(f.r.codec.hasher.Compute(string(encoded)))
				require.True(t, ok, "fixture node must be held in native pool memory")
			}
		}
	}
	heldMembership, err = owner.readRecipientNativeOriginal(coord, f.producer, txHash)
	require.NoError(t, err)
	for _, want := range []struct {
		key   []byte
		proof AccountItemWitness
		item  *recipientSourceItem
	}{{receiptKey, receiptProof, receiptItem}, {memberKey, memberProof, memberItem}, {fundingKey, fundingProof, fundingItem}} {
		before := heldMembership.effectProofBytes
		actual, e := readHeld(heldMembership, want.key)
		require.NoError(t, e)
		require.Equal(t, want.item.record, actual.record)
		require.Equal(t, want.item.key, actual.key)
		require.Same(t, heldMembership, actual.membership)
		charged, e := registryProofBytes(want.proof, before)
		require.NoError(t, e)
		require.Equal(t, before-len(core.SystemAccountAddress)-len(want.key)-charged, heldMembership.effectProofBytes)
	}
	recipientEffects, err := NewOpenEffects(ArgsOpenEffects{Accounts: recipientStore, Marshaller: f.r.codec.marshaller,
		Hasher: f.r.codec.hasher, RecordBytes: f.r.codec.maxBytes})
	require.NoError(t, err)
	recipientPricing, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{identity.class: sp279New})})
	require.NoError(t, err)
	recipientFunding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: recipientStore, Marshaller: f.r.codec.marshaller,
		Hasher: f.r.codec.hasher, Block: &sp223Block{hash: bHash, header: f.encode(t, b), epoch: b.Epoch},
		Prices: recipientPricing, Limits: limits, RecordBytes: f.r.codec.maxBytes})
	require.NoError(t, err)
	require.NotNil(t, reservation)
	// An installed ordinary component accounting record is not the
	// independently admitted first-source physical record. The actual
	// original's bounded held-trie acquisition must remain unavailable.
	anotherOriginal, err := owner.readRecipientNativeOriginal(coord, f.producer, txHash)
	require.NoError(t, err)
	heldRoot, heldJournal := qualSP224State(t, recipientStore)
	absentSource, err := owner.readRecipientDirectFTItemsFromHeldTrie(anotherOriginal, recipientEffects.codec, nil,
		directFTRecordLimits{}, recipientEffects, recipientFunding)
	require.Error(t, err)
	require.Nil(t, absentSource)
	afterHeldRoot, afterHeldJournal := qualSP224State(t, recipientStore)
	require.Equal(t, heldRoot, afterHeldRoot)
	require.Equal(t, heldJournal, afterHeldJournal)
	retainedContext := recipientSourceFundingContext{binding: fundingBinding, priceIdentity: reservation.Identity,
		destination: reservation.Price.Destination, success: reservation.Price.Success, refund: reservation.Price.Refund, completion: reservation.Price.Completion}
	accounting := &recipientSourceEffectBinding{identity: identity, member: memberItem, funding: fundingItem, fundingContext: retainedContext}
	require.True(t, got.bindsSourceAccounting(accounting, recipientEffects.codec, recipientEffects, recipientFunding))
	// The current price on this recipient is not the source's retained price.
	// Replacing the retained context is not a permissible current-price update.
	currentPrice, err := recipientPricing.CarrierPrice(identity.class)
	require.NoError(t, err)
	require.NotEqual(t, reservation.Price, currentPrice)
	accounting.fundingContext = recipientSourceFundingContext{binding: fundingBinding, priceIdentity: recipientFunding.priceIdentity(identity.class, currentPrice),
		destination: currentPrice.Destination, success: currentPrice.Success, refund: currentPrice.Refund, completion: currentPrice.Completion}
	require.False(t, got.bindsSourceAccounting(accounting, recipientEffects.codec, recipientEffects, recipientFunding))
	accounting.fundingContext = retainedContext
	// Independent genuine same-S items prove only their own protected
	// identity. An actual source-origin record is not an accumulator
	// member; the independent accounting receipt is not funding.
	accounting.member = item
	require.False(t, got.bindsSourceAccounting(accounting, recipientEffects.codec, recipientEffects, recipientFunding))
	accounting.member = memberItem
	accounting.funding = receiptItem
	require.False(t, got.bindsSourceAccounting(accounting, recipientEffects.codec, recipientEffects, recipientFunding))
	accounting.funding = nil
	require.False(t, got.bindsSourceAccounting(accounting, recipientEffects.codec, recipientEffects, recipientFunding))
	// A separately constructed owner for the same valid native block must
	// acquire its own membership rather than borrow this owner's object.
	other, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, other.BeginBlock(b, bHash))
	notItsItem, err := other.readRecipientSourceItem(got, core.SystemAccountAddress, f.originKey, proof)
	require.Error(t, err)
	require.Empty(t, notItsItem)
	other.EndBlock(false)
	require.NotEqual(t, s.Epoch, b.Epoch)
	require.NotEmpty(t, proofEpochs)
	for _, epoch := range proofEpochs {
		require.Equal(t, s.Epoch, epoch)
	}
	require.Equal(t, journalBefore, recipientStore.JournalLen())
	rootAfter, err := recipientStore.RootHash()
	require.NoError(t, err)
	require.Equal(t, rootBefore, rootAfter)

	owner.EndBlock(false)
	item, err = owner.readRecipientSourceItem(got, core.SystemAccountAddress, f.originKey, proof)
	require.Error(t, err)
	require.Empty(t, item)
	got, err = owner.readRecipientNativeOriginal(coord, f.producer, txHash)
	require.Error(t, err)
	require.Nil(t, got)

	// An actual signed original and the receipt written by the native
	// accounting owner also work at the exact measured evidence bound.
	// The real membership consumer owns that bound; no synthetic protected
	// source record, terminal result or authority is installed here.
	exactArgs := args
	measuredOwner, err := NewFinalityImport(exactArgs)
	require.NoError(t, err)
	require.NoError(t, measuredOwner.BeginBlock(b, bHash))
	measured, err := measuredOwner.readRecipientNativeOriginal(coord, f.producer, txHash)
	require.NoError(t, err)
	membershipBytes := exactArgs.RecipientEvidenceBytes - measured.effectProofBytes
	// All controls use the already-held native membership from this local
	// component fixture. Unavailability cannot authorize a value operation.
	t.Run("R24SP250NativeMembershipReadAvailability", func(t *testing.T) {
		root, journal := qualSP224State(t, recipientStore)
		checkState := func() {
			after, afterJournal := qualSP224State(t, recipientStore)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		}
		read := func() (*recipientNativeOriginal, error) {
			return measuredOwner.readRecipientNativeOriginal(coord, f.producer, txHash)
		}
		control := func() {
			got, e := read()
			require.NoError(t, e)
			require.Equal(t, measured.originalHash, got.originalHash)
			require.Equal(t, measured.root, got.root)
			checkState()
		}
		control()
		t.Run("unavailable meta header", func(t *testing.T) {
			require.NotEmpty(t, b.MetaBlockHashes)
			key := string(b.MetaBlockHashes[len(b.MetaBlockHashes)-1])
			held, ok := source.headers[key]
			require.True(t, ok)
			delete(source.headers, key)
			defer func() { source.headers[key] = held }()
			got, e := read()
			// Lane I item 3: the executing block's metablock reference is
			// this node's own record: node-local, with the read's cause.
			require.Contains(t, e.Error(), "header not held")
			require.ErrorIs(t, e, vm.ErrDRWAExecution)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e))
			require.Nil(t, got)
			checkState()
			source.headers[key] = held
			control()
		})
		t.Run("integrity service unavailable", func(t *testing.T) {
			base := measuredOwner.reader.integrity
			defer func() { measuredOwner.reader.integrity = base }()
			unavailable := errors.New("local integrity service unavailable")
			fault := &r24SP250HeaderReadAvailability{HeaderIntegrityVerifier: base,
				shard: f.consumer, refusal: unavailable}
			measuredOwner.reader.integrity = fault
			control()
			require.Equal(t, 2, fault.calls)
			for _, at := range []int{1, 2} {
				fault.calls, fault.failAt = 0, at
				got, e := read()
				require.ErrorIs(t, e, unavailable)
				require.Nil(t, got)
				require.Equal(t, at, fault.calls)
				checkState()
				fault.calls, fault.failAt = 0, 0
				control()
			}
		})
		t.Run("unsupported member kind", func(t *testing.T) {
			measuredOwner.mut.Lock()
			got, e := measuredOwner.readRecipientNativeMemberLocked(coord, f.producer, txHash, block.PeerBlock)
			measuredOwner.mut.Unlock()
			require.ErrorIs(t, e, ErrFinalityImport)
			require.Nil(t, got)
			checkState()
			control()
		})
		t.Run("consumer has no meta references", func(t *testing.T) {
			// The local consumer header is detached. No source header,
			// proof, original or protected state is replaced.
			var incomplete block.HeaderV3
			require.NoError(t, f.r.codec.marshaller.Unmarshal(&incomplete, f.encode(t, b)))
			incomplete.MetaBlockHashes = nil
			closed, e := NewFinalityImport(args)
			require.NoError(t, e)
			require.NoError(t, closed.BeginBlock(&incomplete, f.hash(f.encode(t, &incomplete))))
			got, e := closed.readRecipientNativeOriginal(coord, f.producer, txHash)
			require.ErrorIs(t, e, ErrFinalityImport)
			require.Nil(t, got)
			checkState()
			closed.EndBlock(false)
			checkState()
			control()
		})
	})
	itemBytes, err := registryProofBytes(receiptProof, measured.effectProofBytes)
	require.NoError(t, err)
	// Use the same genuinely held, component receipt and the existing
	// native reader. No value effect, price, or source authority is supplied.
	t.Run("R24SP250SourceItemProofBound", func(t *testing.T) {
		root, journal := qualSP224State(t, recipientStore)
		checkState := func() {
			after, afterJournal := qualSP224State(t, recipientStore)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		}
		exactBytes := len(core.SystemAccountAddress) + len(receiptKey) + itemBytes
		for _, delta := range []int{0, -1, 0} {
			boundedArgs := args
			boundedArgs.RecipientEvidenceBytes = membershipBytes + exactBytes + delta
			bounded, e := NewFinalityImport(boundedArgs)
			require.NoError(t, e)
			require.NoError(t, bounded.BeginBlock(b, bHash))
			membership, e := bounded.readRecipientNativeOriginal(coord, f.producer, txHash)
			require.NoError(t, e)
			require.Equal(t, exactBytes+delta, membership.effectProofBytes)
			got, e := bounded.readRecipientSourceItem(membership, core.SystemAccountAddress, receiptKey, receiptProof)
			if delta == 0 {
				require.NoError(t, e)
				require.NotNil(t, got)
				require.Equal(t, receiptItem.record, got.record)
				require.Equal(t, receiptKey, got.key)
				require.Zero(t, membership.effectProofBytes)
			} else {
				require.ErrorIs(t, e, ErrFinalityImport)
				require.Nil(t, got)
				require.Equal(t, exactBytes+delta, membership.effectProofBytes)
			}
			checkState()
			bounded.EndBlock(false)
			checkState()
		}
	})
	t.Run("R24SP250SourceItemProofIdentity", func(t *testing.T) {
		root, journal := qualSP224State(t, recipientStore)
		checkState := func() {
			after, afterJournal := qualSP224State(t, recipientStore)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		}
		for _, key := range [][]byte{receiptKey, memberKey, receiptKey} {
			membership, e := measuredOwner.readRecipientNativeOriginal(coord, f.producer, txHash)
			require.NoError(t, e)
			remaining := membership.effectProofBytes
			got, e := measuredOwner.readRecipientSourceItem(membership, core.SystemAccountAddress, key, receiptProof)
			if bytes.Equal(key, receiptKey) {
				require.NoError(t, e)
				require.NotNil(t, got)
				require.Equal(t, receiptItem.record, got.record)
				require.Equal(t, receiptKey, got.key)
			} else {
				// The held receipt proof cannot stand for another genuine item.
				require.ErrorIs(t, e, ErrInvalidAccountWitness)
				require.Nil(t, got)
			}
			require.Equal(t, remaining-len(core.SystemAccountAddress)-len(key)-itemBytes, membership.effectProofBytes)
			checkState()
		}
	})
	measuredOwner.EndBlock(false)
	exactArgs.RecipientEvidenceBytes = membershipBytes + len(core.SystemAccountAddress) + len(receiptKey) + itemBytes
	exact, err := NewFinalityImport(exactArgs)
	require.NoError(t, err)
	require.NoError(t, exact.BeginBlock(b, bHash))
	exactMember, err := exact.readRecipientNativeOriginal(coord, f.producer, txHash)
	require.NoError(t, err)
	require.Equal(t, len(core.SystemAccountAddress)+len(receiptKey)+itemBytes, exactMember.effectProofBytes)
	exactRead := func() (*recipientSourceItem, error) {
		exact.mut.Lock()
		defer exact.mut.Unlock()
		return exact.readRecipientFreshSourceItemFromHeldTrieLocked(exactMember, receiptKey)
	}
	exactRoot, exactJournal := qualSP224State(t, recipientStore)
	exactItem, err := exactRead()
	require.NoError(t, err)
	require.Equal(t, receiptItem.record, exactItem.record)
	require.Zero(t, exactMember.effectProofBytes)
	exhausted, err := exactRead()
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, exhausted)
	require.Zero(t, exactMember.effectProofBytes)
	exact.EndBlock(false)
	closedItem, err := exactRead()
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, closedItem)
	exactAfter, exactAfterJournal := qualSP224State(t, recipientStore)
	require.Equal(t, exactRoot, exactAfter)
	require.Equal(t, exactJournal, exactAfterJournal)

	// A legitimate B and native carrier under an insufficient deployment
	// evidence bound cannot acquire the item or open a value route.
	limitedArgs := args
	limitedArgs.RecipientEvidenceBytes = len(f.encode(t, b))
	limited, err := NewFinalityImport(limitedArgs)
	require.NoError(t, err)
	require.NoError(t, limited.BeginBlock(b, bHash))
	got, err = limited.readRecipientNativeOriginal(coord, f.producer, txHash)
	require.Error(t, err)
	require.Nil(t, got)
	limited.EndBlock(false)

	// Real retained headers must fit the same evidence allowance. The
	// object identities remain unchanged; only availability is reduced.
	for _, allowance := range []int{1, len(f.w.MetaHeaders[0])} {
		remaining := allowance
		chain, e := owner.recipientMetaChain(b.MetaBlockHashes, &remaining)
		require.Error(t, e)
		require.Nil(t, chain)
		remaining = allowance
		carrier, e := owner.recipientSourceCarrier(f.metas[0], f.producer, f.hash(f.w.Account.ExecutedHeader), &remaining)
		require.Error(t, e)
		require.Nil(t, carrier)
	}
}

// An availability-only test double delegates every intact native verification.
type r24SP250HeaderReadAvailability struct {
	process.HeaderIntegrityVerifier
	shard         uint32
	calls, failAt int
	refusal       error
}

func (r *r24SP250HeaderReadAvailability) Verify(header data.HeaderHandler) error {
	if header.GetShardID() == r.shard {
		r.calls++
		if r.calls == r.failAt {
			return r.refusal
		}
	}
	return r.HeaderIntegrityVerifier.Verify(header)
}

// The same native proof owner construction as the standing canonical result
// qualification; each synthetic shard roster has its own in-memory key.
// No roster or signature is treated as actual programme authority.
func qualF4RecipientNativeProofs(t *testing.T, f *canonicalTestFixture) {
	t.Helper()
	kg := signing.NewKeyGenerator(mcl.NewSuiteBLS12())
	ms, err := multisig.NewBLSMultisig(&llsig.BlsMultiSignerKOSK{}, kg)
	require.NoError(t, err)
	private := make(map[uint32]crypto.PrivateKey)
	public := make(map[uint32]crypto.PublicKey)
	encoded := make(map[uint32][]byte)
	for _, shard := range []uint32{f.producer, core.MetachainShardId} {
		private[shard], public[shard] = kg.GeneratePair()
		encoded[shard], err = public[shard].ToByteArray()
		require.NoError(t, err)
	}
	require.NotEqual(t, encoded[f.producer], encoded[core.MetachainShardId])
	args := f.ReaderArgs()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.AndromedaFlag)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
		return flag == common.AndromedaFlag && epoch == 4
	}
	validator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{Hasher: args.Hasher, Marshalizer: args.Marshaller, EnableEpochsHandler: flags})
	require.NoError(t, err)
	integrity, err := headerCheck.NewHeaderIntegrityVerifier([]byte("unit-chain"), &testscommon.HeaderVersionHandlerStub{})
	require.NoError(t, err)
	proofs, err := headerCheck.NewHeaderSigVerifier(&headerCheck.ArgsHeaderSigVerifier{
		Marshalizer: args.Marshaller, Hasher: args.Hasher, KeyGen: kg, SingleSigVerifier: &blsSingle.BlsSingleSigner{},
		MultiSigContainer: &cryptoMocks.MultiSignerContainerStub{GetMultiSignerCalled: func(uint32) (crypto.MultiSignerV2, error) { return ms, nil }},
		NodesCoordinator: &shardingMocks.NodesCoordinatorMock{GetAllEligibleValidatorsPublicKeysForShardCalled: func(_ uint32, shard uint32) ([]string, error) {
			key, found := encoded[shard]
			if !found {
				return nil, errors.New("no synthetic native roster")
			}
			return []string{string(key)}, nil
		}},
		FallbackHeaderValidator: &testscommon.FallBackHeaderValidatorStub{}, EnableEpochsHandler: flags,
		HeadersPool: &mock.HeadersCacherStub{}, ProofsPool: &pools.ProofsPoolMock{}, StorageService: &genericMocks.ChainStorerMock{},
		PubKeysHandler: &consensusMocks.SigningHandlerStub{GetPubKeysFromBytesCalled: func(raw [][]byte) ([]crypto.PublicKey, error) {
			var keys []crypto.PublicKey
			for _, key := range raw {
				p, e := kg.PublicKeyFromByteArray(key)
				if e != nil {
					return nil, e
				}
				keys = append(keys, p)
			}
			return keys, nil
		}},
	})
	require.NoError(t, err)
	f.SetNativeValidators(validator, integrity)
	f.InstallNativeProofVerifier(t, proofs, func(p *block.HeaderProof) error {
		share, e := ms.CreateSignatureShareV2(private[p.HeaderShardId], p.HeaderHash)
		if e != nil {
			return e
		}
		p.AggregatedSignature, e = ms.AggregateSigsV2([]crypto.PublicKey{public[p.HeaderShardId]}, [][]byte{share})
		p.PubKeysBitmap = []byte{1}
		return e
	})
}
