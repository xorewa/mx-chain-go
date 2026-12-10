package processing

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	"github.com/multiversx/mx-chain-go/process/receipts"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/stretchr/testify/require"
)

func sp280SendLifecycle(t *testing.T, r *qualSP238Registering, value int64, gas uint64, call string) ([]byte, []string) {
	w, s := r.w, r.w.source
	tx := &transaction.Transaction{Nonce: r.nonce, SndAddr: r.issuer, RcvAddr: bytes.Clone(core.ESDTSCAddress), Value: big.NewInt(value),
		GasPrice: 1, GasLimit: gas, Data: []byte(call), ChainID: []byte(s.ChainID), Version: 1}
	r.nonce++
	message, err := tx.GetDataForSigning(s.Converter, s.SignMarshalizer, s.TxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = s.Signer.Sign(r.key, message)
	require.NoError(t, err)
	raw, err := s.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	intercepted, err := nativeValidation.NewInterceptedTransaction(raw, s.ProtoMarshalizer, s.SignMarshalizer, s.Hasher, s.KeyGen, s.Signer,
		s.Converter, s.Coordinator, s.FeeHandler, s.VerifiedTransactions, s.ArgsParser, []byte(s.ChainID), false, s.TxSignHasher, s.VersionChecker, s.EnableEpochsHandler)
	require.NoError(t, err)
	require.NoError(t, intercepted.CheckValidity())
	hash := intercepted.Hash()
	w.pool.AddDataWithNativeValidationReceipt(hash, intercepted.Transaction(), len(raw), process.ShardCacherIdentifier(r.shard, core.MetachainShardId), intercepted.NativeValidationReceipt())
	last, err := w.process(&block.MiniBlock{SenderShardID: r.shard, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: [][]byte{hash}})
	require.NoError(t, err)
	require.Equal(t, 0, last)
	return hash, w.outcome()
}

// The synthetic qualification pre-funds two explicit receipt slots. This
// fixture is not a production source-debit or allocation owner.
type sp280SyntheticAllocation struct {
	payer []byte
	slots int
	seen  map[string]bool
}

func (a *sp280SyntheticAllocation) IsInterfaceNil() bool { return a == nil }
func (a *sp280SyntheticAllocation) CheckPreFundedNativeReceipt(original, payer []byte, maxEncodedBytes uint64, _ drwa.SourceReceiptCoordinates) (bool, error) {
	return bytes.Equal(a.payer, payer) && maxEncodedBytes <= 4096 && a.slots > 0 && !a.seen[string(original)], nil
}

func (a *sp280SyntheticAllocation) ClaimPreFundedNativeReceipt(original, payer []byte, encodedBytes uint64, _ drwa.SourceReceiptCoordinates) (drwa.NativeReceiptClaim, error) {
	if !bytes.Equal(a.payer, payer) || encodedBytes > 4096 {
		return 0, drwa.ErrSourceReceiptInvalid
	}
	if a.seen[string(original)] {
		return drwa.NativeReceiptClaimAlreadyRecorded, nil
	}
	if a.slots == 0 {
		return 0, drwa.ErrSourceReceiptInvalid
	}
	a.slots--
	a.seen[string(original)] = true
	return drwa.NativeReceiptClaimReserved, nil
}

func sp280LifecycleFields(t *testing.T, r *qualSP238Registering, entries map[string]data.TransactionHandler, hash []byte) ([][]byte, []byte) {
	t.Helper()
	var entry *receipt.Receipt
	var receiptHash []byte
	for key, tx := range entries {
		candidate, ok := tx.(*receipt.Receipt)
		if ok && bytes.Equal(candidate.TxHash, hash) {
			require.Nil(t, entry, "exactly one receipt per original")
			entry, receiptHash = candidate, []byte(key)
		}
	}
	require.NotNil(t, entry)
	require.Equal(t, r.issuer, entry.SndAddr)
	require.Zero(t, entry.Value.Sign())
	framed := &batch.Batch{}
	require.NoError(t, r.w.source.ProtoMarshalizer.Unmarshal(framed, entry.Data))
	require.Len(t, framed.Data, 10)
	require.Equal(t, []byte("DRWA/NATIVE_LIFECYCLE_RECEIPT/candidate2"), framed.Data[0])
	require.Equal(t, hash, framed.Data[1])
	require.Equal(t, r.issuer, framed.Data[2])
	require.Equal(t, []byte{255, 255, 255, 255, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 50, 0, 0, 0, 0, 0, 0, 1, 244}, framed.Data[8])
	return framed.Data, receiptHash
}

func TestQualSP280FactoryLifecycleAccountingJournalHandoff(t *testing.T) {
	r := qualSP238RegisteringNew(t, core.FungibleESDT)
	// Actual native ReceiptBlock processor and disk-backed unsigned receipt
	// store, with the synthetic slots above. This deliberately does not
	// assert production atomic commit/error propagation or canonical finality.
	path := filepath.Join(t.TempDir(), "receipt-db")
	open := func() *dataRetriever.ChainStorer {
		db, err := database.NewSerialDB(path, 1, 1, 10, 0)
		require.NoError(t, err)
		c, err := cache.NewLRUCache(32)
		require.NoError(t, err)
		unit, err := storageunit.NewStorageUnit(c, db)
		require.NoError(t, err)
		store := dataRetriever.NewChainStorer()
		store.AddStorer(dataRetriever.ReceiptsUnit, unit)
		return store
	}
	store := open()
	allocation := &sp280SyntheticAllocation{payer: r.issuer, slots: 2, seen: map[string]bool{}}
	container := containers.NewIntermediateTransactionHandlersContainer()
	journal, err := prepareDRWANativeReceiptJournal(&drwaNativeReceiptJournalInputs{allocation: allocation, maxBytes: 4096}, r.w.source.Hasher, r.w.source.ProtoMarshalizer, r.w.shards, store, r.w.source.FeeHandler, container)
	require.NoError(t, err)
	processor, err := container.Get(block.ReceiptBlock)
	require.NoError(t, err)
	require.NoError(t, r.w.node.pcf.drwaRegistrationIngress.SetNativeLifecycleReceiptJournal(journal))
	const gas = 60_000_000
	intent, signals := sp280SendLifecycle(t, r, 0, gas, r.intentCall())
	for _, line := range signals {
		require.False(t, strings.HasPrefix(line, "signalError|"))
	}
	f, intentHash := sp280LifecycleFields(t, r, processor.GetAllCurrentFinishedTxs(), intent)
	require.Equal(t, r.w.fees[string(intent)].Bytes(), f[5])
	require.Equal(t, r.w.refundGas[string(intent)], binary.BigEndian.Uint64(f[4][8:]))
	before, err := r.w.node.user.RootHash()
	require.NoError(t, err)
	refused, signals := sp280SendLifecycle(t, r, 1000, 2, r.registrationCall())
	require.Contains(t, strings.Join(signals, "\n"), "signalError|")
	after, err := r.w.node.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after, "refused operation preserves the entire account root")
	// The native signalError above is the refusal outcome. It must not pay
	// for or retain a receipt even though its native fee accounting remains.
	require.Equal(t, big.NewInt(2), r.w.fees[string(refused)])
	require.Zero(t, r.w.refundGas[string(refused)])
	require.False(t, allocation.seen[string(refused)])
	require.Equal(t, 1, allocation.slots)
	require.Len(t, processor.GetAllCurrentFinishedTxs(), 1)
	require.Equal(t, []byte{0, 0, 0, 0, 0, 0, 0, 0}, r.value("DRWA@registry@count"))
	success, signals := sp280SendLifecycle(t, r, 1000, gas, r.registrationCall())
	for _, line := range signals {
		require.False(t, strings.HasPrefix(line, "signalError|"))
	}
	f, successHash := sp280LifecycleFields(t, r, processor.GetAllCurrentFinishedTxs(), success)
	require.Zero(t, f[7][0]&1)
	require.Equal(t, r.w.fees[string(success)].Uint64(), binary.BigEndian.Uint64(f[4]))
	require.Equal(t, r.w.refundGas[string(success)], binary.BigEndian.Uint64(f[4][8:]))
	require.Equal(t, r.w.fees[string(success)].Bytes(), f[5])
	require.Equal(t, r.w.refundGas[string(success)], new(big.Int).SetBytes(f[6]).Uint64())
	t.Logf("native metachain gas=%d refund=%d feeAtomic=%s refundAtomic=%s", binary.BigEndian.Uint64(f[4]), binary.BigEndian.Uint64(f[4][8:]), new(big.Int).SetBytes(f[5]), new(big.Int).SetBytes(f[6]))
	if r.w.refundGas[string(success)] != 0 {
		require.Equal(t, r.issuer, f[3])
		require.Zero(t, f[7][0]&4, "cross shard refund is emitted and not credited here")
	}
	before, err = r.w.node.user.RootHash()
	require.NoError(t, err)
	full, signals := sp280SendLifecycle(t, r, 0, gas, r.intentCall())
	require.Contains(t, strings.Join(signals, "\n"), "signalError|")
	after, err = r.w.node.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after, "full allocation must reject without a root change")
	require.False(t, allocation.seen[string(full)])
	require.Zero(t, allocation.slots)
	require.Len(t, processor.GetAllCurrentFinishedTxs(), 2)
	ordinary, signals := sp280SendLifecycle(t, r, 1000, gas, "issue@4f7264696e617279@4f5244@03e8@02")
	for _, line := range signals {
		require.False(t, strings.HasPrefix(line, "signalError|"), line)
	}
	require.False(t, allocation.seen[string(ordinary)])
	require.Zero(t, allocation.slots)
	require.Len(t, processor.GetAllCurrentFinishedTxs(), 2)
	require.Empty(t, r.value("DRWA@sourceReceipt@nativeMeta@"+string(refused)))
	require.Empty(t, r.value("DRWA@sourceReceipt@nativeMeta@"+string(success)))
	minis := processor.CreateAllInterMiniBlocks()
	require.Len(t, minis, 1)
	require.Equal(t, block.ReceiptBlock, minis[0].Type)
	require.Len(t, minis[0].TxHashes, 2)
	processor.SaveCurrentIntermediateTxToStorage()
	miniHash, err := core.CalculateHash(r.w.source.ProtoMarshalizer, r.w.source.Hasher, minis[0])
	require.NoError(t, err)
	receiptHash, err := core.CalculateHash(r.w.source.ProtoMarshalizer, r.w.source.Hasher, &batch.Batch{Data: [][]byte{miniHash}})
	require.NoError(t, err)
	repo, err := receipts.NewReceiptsRepository(receipts.ArgsNewReceiptsRepository{Marshaller: r.w.source.ProtoMarshalizer, Hasher: r.w.source.Hasher, Store: store})
	require.NoError(t, err)
	require.NoError(t, repo.SaveReceiptsForExecResult(holders.NewReceiptsHolder(minis), &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: r.w.source.Hasher.Compute("executed"), HeaderNonce: 50, HeaderEpoch: 12}}, ReceiptsHash: receiptHash}))
	require.NoError(t, store.CloseAll())
	reopened := open()
	t.Cleanup(func() { _ = reopened.CloseAll() })
	loaded, err := drwa.LoadNativeLifecycleReceiptEvidence(reopened, r.w.source.ProtoMarshalizer, r.w.source.Hasher, 12, receiptHash, 1<<20)
	require.NoError(t, err)
	require.Len(t, loaded.Miniblocks, 1)
	require.Len(t, loaded.ReceiptPayloads, 2)
	var payloadBytes, keyBytes int
	for _, record := range []struct{ key, original []byte }{{intentHash, intent}, {successHash, success}} {
		raw, err := reopened.Get(dataRetriever.ReceiptsUnit, record.key)
		require.NoError(t, err)
		require.Equal(t, record.key, r.w.source.Hasher.Compute(string(raw)))
		decoded, err := journal.DecodeNativeLifecycleReceipt(raw)
		require.NoError(t, err)
		require.False(t, decoded.Refused)
		require.Equal(t, record.original, decoded.OriginalHash)
		payloadBytes += len(raw)
		keyBytes += len(record.key)
		t.Logf("accepted metachain receipt payload bytes=%d key bytes=%d", len(raw), len(record.key))
	}
	holderBytes, err := reopened.Get(dataRetriever.ReceiptsUnit, receiptHash)
	require.NoError(t, err)
	// Measured exact fixture bytes; this is not a full-lifecycle limit or
	// price (source, proof pins, and storage overhead are not counted).
	require.Equal(t, 488, payloadBytes)
	require.Len(t, holderBytes, 85)
	require.Equal(t, 96, keyBytes+len(receiptHash))
	t.Logf("synthetic meta receipt-only measurement: records=%d payload bytes=%d holder bytes=%d total key bytes=%d", len(loaded.ReceiptPayloads), payloadBytes, len(holderBytes), keyBytes+len(receiptHash))
}

func TestQualSP280NativeReceiptPreparationIsExplicit(t *testing.T) {
	r := qualSP238RegisteringNew(t, core.FungibleESDT)
	container := containers.NewIntermediateTransactionHandlersContainer()
	store := dataRetriever.NewChainStorer()
	require.Nil(t, (*processComponentsFactory)(nil).nativeReceiptJournalInputs())
	require.Nil(t, (&processComponentsFactory{}).nativeReceiptJournalInputs())
	require.Nil(t, r.w.node.pcf.nativeReceiptJournalInputs())
	h, m, s, f := r.w.source.Hasher, r.w.source.ProtoMarshalizer, r.w.shards, r.w.source.FeeHandler
	journal, err := prepareDRWANativeReceiptJournal(nil, h, m, s, store, f, container)
	require.NoError(t, err)
	require.Nil(t, journal)
	require.Zero(t, container.Len())
	_, err = prepareDRWANativeReceiptJournal(&drwaNativeReceiptJournalInputs{}, h, m, s, store, f, container)
	require.ErrorIs(t, err, drwa.ErrSourceReceiptInvalid)
	allocation := &sp280SyntheticAllocation{payer: r.issuer, slots: 1, seen: map[string]bool{}}
	inputs := &drwaNativeReceiptJournalInputs{allocation: allocation, maxBytes: 4096}
	r.w.node.pcf.drwaRegistrationIngressInputs.nativeReceiptJournal = inputs
	require.Same(t, inputs, r.w.node.pcf.nativeReceiptJournalInputs())
	root, err := r.w.node.user.RootHash()
	require.NoError(t, err)
	at := r.w.node.user.JournalLen()
	refused, err := prepareDRWANativeReceiptJournal(inputs, nil, m, s, store, f, container)
	require.ErrorIs(t, err, process.ErrNilHasher)
	require.Nil(t, refused)
	require.Zero(t, container.Len())
	after, err := r.w.node.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, at, r.w.node.user.JournalLen())
	journal, err = prepareDRWANativeReceiptJournal(inputs, h, m, s, store, f, container)
	require.NoError(t, err)
	require.NotNil(t, journal)
	require.Equal(t, 1, container.Len())
	root, err = r.w.node.user.RootHash()
	require.NoError(t, err)
	at = r.w.node.user.JournalLen()
	retained, err := container.Get(block.ReceiptBlock)
	require.NoError(t, err)
	refused, err = prepareDRWANativeReceiptJournal(inputs, h, m, s, store, f, container)
	require.ErrorIs(t, err, process.ErrContainerKeyAlreadyExists)
	require.Nil(t, refused)
	require.Equal(t, 1, container.Len())
	after, err = r.w.node.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, at, r.w.node.user.JournalLen())
	stillRetained, err := container.Get(block.ReceiptBlock)
	require.NoError(t, err)
	require.Same(t, retained, stillRetained)
}

func TestQualSP280OrdinaryIssueJournalAndOutputsUnchanged(t *testing.T) {
	with, base := qualLanetP43MetaNode(t, true), qualLanetP43MetaNode(t, true)
	require.NoError(t, with.owner.BeginExecution())
	require.NoError(t, base.owner.BeginExecution())
	container := containers.NewIntermediateTransactionHandlersContainer()
	allocation := &sp280SyntheticAllocation{payer: bytes.Repeat([]byte{2}, 32), slots: 1, seen: map[string]bool{}}
	pcf := with.pcf
	journal, err := prepareDRWANativeReceiptJournal(&drwaNativeReceiptJournalInputs{allocation: allocation, maxBytes: 4096},
		pcf.coreData.Hasher(), pcf.coreData.InternalMarshalizer(), pcf.bootstrapComponents.ShardCoordinator(), dataRetriever.NewChainStorer(),
		pcf.coreData.EconomicsData(), container)
	require.NoError(t, err)
	require.NoError(t, pcf.drwaRegistrationIngress.SetNativeLifecycleReceiptJournal(journal))
	withTx, withOut := qualLanetP43MetaTxs(t, with)
	baseTx, baseOut := qualLanetP43MetaTxs(t, base)
	withBefore, err := with.user.RootHash()
	require.NoError(t, err)
	baseBefore, err := base.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, baseBefore, withBefore)
	beforeWith, beforeBase := with.user.JournalLen(), base.user.JournalLen()
	issue := qualLanetP43Issues()["FNG"]
	wantCode, wantErr := baseTx(qualLanetP43TxOf(issue(), 0))
	gotCode, gotErr := withTx(qualLanetP43TxOf(issue(), 0))
	require.Equal(t, wantErr, gotErr)
	require.Equal(t, wantCode, gotCode)
	require.Equal(t, baseOut.results, withOut.results)
	require.Equal(t, baseOut.logs, withOut.logs)
	require.Equal(t, base.user.JournalLen()-beforeBase, with.user.JournalLen()-beforeWith)
	rootBase, err := base.user.Commit()
	require.NoError(t, err)
	rootWith, err := with.user.Commit()
	require.NoError(t, err)
	require.Equal(t, rootBase, rootWith)
	require.NotEqual(t, baseBefore, rootBase)
	receiptProc, err := container.Get(block.ReceiptBlock)
	require.NoError(t, err)
	require.Empty(t, receiptProc.GetAllCurrentFinishedTxs())
	require.Equal(t, 1, allocation.slots)
	require.Empty(t, allocation.seen)
}

// ConfigureSP280ReceiptJournalForTests supplies an intentionally malformed
// startup wiring to the full factory. The switch is never a product default;
// the external factory test must prove malformed installation fails closed.
func (pcf *processComponentsFactory) ConfigureSP280ReceiptJournalForTests(validAllocation bool) {
	inputs := &drwaNativeReceiptJournalInputs{}
	if validAllocation {
		inputs.allocation = &sp280SyntheticAllocation{payer: bytes.Repeat([]byte{1}, 32), slots: 1, seen: map[string]bool{}}
		inputs.maxBytes = 4096
	}
	pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{nativeReceiptJournal: inputs}
}
