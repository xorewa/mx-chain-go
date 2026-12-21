package processing_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"reflect"
	"sync"
	"testing"
	"unsafe"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm"
)

// EXT-5/6 point 3 (coordinator, 18 Dec): a cross-shard ESDTTransfer of a
// registered DRWA FT on the shard nodes the factory's own block processor
// creator constructs (as qual_sp268_protected_original_routes_test.go), the
// production owner wiring of factory/processing/drwaDirectHolderOwner.go
// L66-90 (no DirectSource, ValueFunding, RecipientSourceEffect or
// RecipientResources). The only stand-in is the registered-token
// precondition (ClaudeP0RegisteredToken). The same token unregistered is the
// ordinary control.
//
// Source shard 0: the original the owner selects is refused before any
// debit (process/drwa/nativeDirectFTSource.go L227-230) and the refusal is
// an ordinary failed transaction, ErrFailedTransaction, which the V2
// processor returns only after handing the transaction to the invalid
// transactions forwarder (processorV2/processV2.go L910-922).
// Destination shard 1: the same original, if it is executed there, is
// selected again and ends in ExecutionFailed with vm.ErrDRWAExecution
// (processorV2/drwaDirectHolderOwner.go L78-83), the class that fails the
// block (process/block/preprocess/transactions.go L960-962).

const claudeP0Token = "RWAF-abcdef"

type claudeP0Node struct {
	codec  marshal.Marshalizer
	spy    *claudeP0OwnerSpy
	txs    process.TransactionProcessor
	user   *state.AccountsDB
	shards *mock.MultipleShardsCoordinatorMock
	sign   func(tx *transaction.Transaction) ([]byte, func([]byte) []byte)
	msg    func(tx *transaction.Transaction) []byte
	begin  func()
}

func claudeP0NodeOf(t *testing.T, self uint32, registered bool) *claudeP0Node {
	t.Helper()
	shards := mock.NewMultiShardsCoordinatorMock(2)
	shards.CurrentShard = self
	args := components.GetProcessComponentsFactoryArgs(shards)
	t.Cleanup(func() { _ = args.State.Close() })
	// The production per-transaction limits (gasScheduleV9.toml:841-844,
	// in force from epoch 0). The shared test gas map has none, so the
	// builtin counters gate would refuse every DRWA original before its owner.
	notifier, ok := args.GasSchedule.(*testscommon.GasScheduleNotifierMock)
	require.True(t, ok)
	notifier.GasSchedule[common.MaxPerTransaction] = map[string]uint64{
		"MaxBuiltInCallsPerTx": 100, "MaxNumberOfTransfersPerTx": 250, "MaxNumberOfTrieReadsPerTx": 1500}
	pcf, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	created, err := pcf.Create()
	require.NoError(t, err)
	t.Cleanup(func() { _ = created.Close() })
	user := processComp.SP268OriginalWorld(t, pcf, true, false)
	var txs process.TransactionProcessor
	scheduled := &testscommon.ScheduledTxsExecutionStub{SetTransactionProcessorCalled: func(created process.TransactionProcessor) { txs = created }}
	bp, _, err := pcf.NewBlockProcessor(&testscommon.RequestHandlerStub{}, &processMocks.ForkDetectorStub{}, &mock.EpochStartTriggerStub{},
		&mock.BoostrapStorerStub{}, &testscommon.ValidatorStatisticsProcessorStub{}, &mock.HeaderValidatorStub{}, &mock.BlockTrackerStub{},
		&mock.PendingMiniBlocksHandlerStub{}, &sync.RWMutex{}, scheduled, &testscommon.ProcessedMiniBlocksTrackerStub{},
		&testscommon.ReceiptsRepositoryStub{}, &testscommon.BlockProcessingCutoffStub{}, &testscommon.MissingTrieNodesNotifierStub{},
		&testscommon.SentSignatureTrackerStub{}, &processMocks.ExecutionManagerMock{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = bp.Close() })
	require.NotNil(t, txs)
	token := "ANOTHER-000000"
	if registered {
		token = claudeP0Token
	}
	processComp.ClaudeP0RegisteredToken(pcf, token)
	shards.ComputeIdCalled = func(address []byte) uint32 {
		if bytes.Equal(address, core.ESDTSCAddress) {
			return core.MetachainShardId
		}
		return shards.CurrentShard
	}
	return &claudeP0Node{codec: args.CoreData.InternalMarshalizer(), txs: txs, user: user, shards: shards,
		sign: func(tx *transaction.Transaction) ([]byte, func([]byte) []byte) {
			return processComp.SP268OriginalSigner(t, pcf, tx)
		},
		msg:   func(tx *transaction.Transaction) []byte { return processComp.SP268OriginalMessage(t, pcf, tx) },
		begin: func() { processComp.SP268OriginalBegin(t, pcf, 12, 440) }}
}

type claudeP0Account struct {
	nonce   uint64
	balance string
	token   []byte
}

func (n *claudeP0Node) account(t *testing.T, address []byte) claudeP0Account {
	t.Helper()
	loaded, err := n.user.GetExistingAccount(address)
	if errors.Is(err, state.ErrAccNotFound) {
		return claudeP0Account{}
	}
	require.NoError(t, err)
	account := loaded.(state.UserAccountHandler)
	token, _, err := account.RetrieveValue(append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), claudeP0Token...))
	if errors.Is(err, state.ErrNilTrie) && len(account.GetRootHash()) == 0 {
		token, err = nil, nil
	}
	require.NoError(t, err)
	return claudeP0Account{nonce: account.GetNonce(), balance: account.GetBalance().String(), token: bytes.Clone(token)}
}

func (n *claudeP0Node) fund(t *testing.T, address []byte) {
	t.Helper()
	loaded, err := n.user.LoadAccount(address)
	require.NoError(t, err)
	account := loaded.(state.UserAccountHandler)
	require.NoError(t, account.AddToBalance(new(big.Int).Exp(big.NewInt(10), big.NewInt(20), nil)))
	require.NoError(t, n.user.SaveAccount(account))
}

// fundToken gives the address a balance of the token (ESDT key of its data
// trie), encoded with the node's own internal marshaller (the harness uses
// JSON, testscommon/components/components.go:56), so that a refusal leaving
// it unchanged is a real no-debit (the funded ordinary control debits it).
func (n *claudeP0Node) fundToken(t *testing.T, address []byte, value int64) {
	t.Helper()
	loaded, err := n.user.LoadAccount(address)
	require.NoError(t, err)
	account := loaded.(state.UserAccountHandler)
	raw, err := n.codec.Marshal(&esdt.ESDigitalToken{Value: big.NewInt(value)})
	require.NoError(t, err)
	require.NoError(t, account.SaveKeyValue(append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), claudeP0Token...), raw))
	require.NoError(t, n.user.SaveAccount(account))
}

// claudeP0OwnerSpy delegates every call to the production direct-holder
// owner the creator installed, and records what ExecuteOriginal returned.
type claudeP0OwnerSpy struct {
	scrCommon.DRWADirectHolderOwner
	calls int
	err   error
}

func (s *claudeP0OwnerSpy) ExecuteOriginal(tx *transaction.Transaction, auth *nativeTx.LeaseOriginalAuthentication,
	input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	s.calls++
	out, err := s.DRWADirectHolderOwner.ExecuteOriginal(tx, auth, input)
	s.err = err
	return out, err
}

func claudeP0Field(t *testing.T, holder reflect.Value, name string) reflect.Value {
	t.Helper()
	field := holder.FieldByName(name)
	require.True(t, field.IsValid(), name)
	return reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem()
}

// claudeP0SpyOnOwner wraps, in place, the owner held by the active V2 smart
// contract processor behind the creator's transaction processor. TEST ONLY.
func claudeP0SpyOnOwner(t *testing.T, txs process.TransactionProcessor) *claudeP0OwnerSpy {
	t.Helper()
	base := claudeP0Field(t, reflect.ValueOf(txs).Elem(), "baseTxProcessor").Elem()
	proxy := claudeP0Field(t, base, "scProcessor").Elem().Elem()
	active := claudeP0Field(t, proxy, "processor").Elem().Elem()
	held := claudeP0Field(t, active, "drwaDirectHolderOwner")
	owner, ok := held.Interface().(scrCommon.DRWADirectHolderOwner)
	require.True(t, ok)
	require.NotNil(t, owner, "the creator installed the production owner")
	if spy, wrapped := owner.(*claudeP0OwnerSpy); wrapped {
		return spy
	}
	spy := &claudeP0OwnerSpy{DRWADirectHolderOwner: owner}
	held.Set(reflect.ValueOf(spy))
	return spy
}

// claudeP0ChainHas finds an error with exactly this text in the wrap chain
// (errDirectHolderRoute is unexported; DRWAPublicError shows only its
// public message).
func claudeP0ChainHas(err error, text string) bool {
	if err == nil {
		return false
	}
	if err.Error() == text {
		return true
	}
	switch x := err.(type) {
	case interface{ Unwrap() []error }:
		for _, inner := range x.Unwrap() {
			if claudeP0ChainHas(inner, text) {
				return true
			}
		}
	case interface{ Unwrap() error }:
		return claudeP0ChainHas(x.Unwrap(), text)
	}
	return false
}

// tokenValue decodes a balance read by account() with the node's marshaller.
func (n *claudeP0Node) tokenValue(t *testing.T, raw []byte) *big.Int {
	t.Helper()
	require.NotEmpty(t, raw)
	balance := &esdt.ESDigitalToken{}
	require.NoError(t, n.codec.Unmarshal(balance, raw))
	return balance.Value
}

type claudeP0Outcome struct {
	code                  vmcommon.ReturnCode
	err                   error
	journal               int
	start, root           []byte
	senderBefore, sender  claudeP0Account
	receiverBefore, recvr claudeP0Account
}

// transfer: a signed ESDTTransfer of claudeP0Token from a sender the source
// shard holds to a receiver on the other shard; executed on n, whose own
// shard is either the sender's (source) or the receiver's (destination).
func claudeP0Transfer(t *testing.T, signer *claudeP0Node) (*transaction.Transaction, []byte, []byte) {
	t.Helper()
	tx := &transaction.Transaction{Nonce: 0, RcvAddr: bytes.Repeat([]byte{0x55}, 32), GasLimit: 5_000_000,
		Data: []byte(core.BuiltInFunctionESDTTransfer + "@" + hex.EncodeToString([]byte(claudeP0Token)) + "@0a")}
	sender, sign := signer.sign(tx)
	tx.Signature = sign(signer.msg(tx))
	return tx, sender, tx.RcvAddr
}

func (n *claudeP0Node) process(t *testing.T, tx *transaction.Transaction, senderShard, receiverShard uint32, fundSender bool) claudeP0Outcome {
	t.Helper()
	n.shards.ComputeIdCalled = func(address []byte) uint32 {
		switch {
		case bytes.Equal(address, core.ESDTSCAddress):
			return core.MetachainShardId
		case bytes.Equal(address, tx.SndAddr):
			return senderShard
		case bytes.Equal(address, tx.RcvAddr):
			return receiverShard
		}
		return n.shards.CurrentShard
	}
	if fundSender {
		n.fund(t, tx.SndAddr)
	}
	start, err := n.user.Commit()
	require.NoError(t, err)
	n.begin()
	if senderShard == n.shards.CurrentShard {
		// Only on the source: the spy does not carry the destination
		// settlement interface of the production owner.
		n.spy = claudeP0SpyOnOwner(t, n.txs)
	}
	out := claudeP0Outcome{start: start, senderBefore: n.account(t, tx.SndAddr), receiverBefore: n.account(t, tx.RcvAddr)}
	out.code, out.err = n.txs.ProcessTransaction(tx)
	out.journal = n.user.JournalLen()
	out.root, err = n.user.Commit()
	require.NoError(t, err)
	out.sender, out.recvr = n.account(t, tx.SndAddr), n.account(t, tx.RcvAddr)
	return out
}

func TestQualClaudeP0CrossShardRegisteredTransferOnFactoryShards(t *testing.T) {
	t.Run("source_refuses_as_an_ordinary_failed_transaction", func(t *testing.T) {
		source := claudeP0NodeOf(t, 0, true)
		tx, sender, receiver := claudeP0Transfer(t, source)
		source.fundToken(t, sender, 100)
		out := source.process(t, tx, 0, 1, true)
		t.Logf("source: code=%v err=%v owner=%v", out.code, out.err, source.spy.err)
		// The refusal is the owner's: nativeDirectFTSource.go L227-230
		// (DirectSource and ValueFunding unbound) returns
		// errDirectHolderRoute, which ExecuteOriginal maps to a public
		// ErrDRWADirectHolderRefused refusal (directHolderNativeOwner.go L249-254).
		require.Equal(t, 1, source.spy.calls, "the builtin counters gate passed; the owner was entered")
		require.ErrorIs(t, source.spy.err, vm.ErrDRWADirectHolderRefused)
		require.False(t, errors.Is(source.spy.err, vm.ErrDRWAExecution))
		require.True(t, claudeP0ChainHas(source.spy.err, "DRWA direct holder route not admitted"), "%v", source.spy.err)
		require.Equal(t, vmcommon.UserError, out.code)
		require.True(t, out.err == process.ErrFailedTransaction, "an ordinary failed transaction, forwarded as invalid (err=%v)", out.err)
		require.Equal(t, out.senderBefore.nonce+1, out.sender.nonce, "the native payment: the nonce")
		before, _ := new(big.Int).SetString(out.senderBefore.balance, 10)
		after, _ := new(big.Int).SetString(out.sender.balance, 10)
		require.Equal(t, -1, after.Cmp(before), "the native payment: the fee")
		require.Zero(t, source.tokenValue(t, out.senderBefore.token).Cmp(big.NewInt(100)), "the sender holds 100")
		require.Equal(t, out.senderBefore.token, out.sender.token, "no token is debited")
		require.Zero(t, source.tokenValue(t, out.sender.token).Cmp(big.NewInt(100)))
		require.Equal(t, out.receiverBefore, out.recvr, "nothing reaches the receiver")
		require.Equal(t, receiver, tx.RcvAddr)
	})
	t.Run("destination_execution_is_a_DRWA_execution_failure", func(t *testing.T) {
		signer := claudeP0NodeOf(t, 0, true)
		tx, _, _ := claudeP0Transfer(t, signer)
		destination := claudeP0NodeOf(t, 1, true)
		out := destination.process(t, tx, 0, 1, false)
		t.Logf("destination: code=%v err=%v", out.code, out.err)
		require.Equal(t, vmcommon.ExecutionFailed, out.code)
		require.ErrorIs(t, out.err, vm.ErrDRWAExecution)
		require.Equal(t, out.start, out.root, "nothing is written")
		require.Equal(t, out.receiverBefore, out.recvr, "nothing is credited")
	})
	t.Run("ordinary_control_source_failure", func(t *testing.T) {
		source := claudeP0NodeOf(t, 0, false)
		tx, _, _ := claudeP0Transfer(t, source)
		out := source.process(t, tx, 0, 1, true)
		t.Logf("ordinary source: code=%v err=%v", out.code, out.err)
		require.Equal(t, vmcommon.UserError, out.code)
		require.True(t, out.err == process.ErrFailedTransaction, "insufficient ESDT balance: an ordinary failed transaction (err=%v)", out.err)
		require.Equal(t, out.senderBefore.nonce+1, out.sender.nonce)
	})
	t.Run("ordinary_control_source_debits_a_funded_sender", func(t *testing.T) {
		// The same funding, on an unregistered token: the ordinary builtin
		// debits it, so the no-debit assertion above can fail.
		source := claudeP0NodeOf(t, 0, false)
		tx, sender, _ := claudeP0Transfer(t, source)
		source.fundToken(t, sender, 100)
		out := source.process(t, tx, 0, 1, true)
		t.Logf("ordinary funded source: code=%v err=%v", out.code, out.err)
		require.Equal(t, vmcommon.Ok, out.code)
		require.NoError(t, out.err)
		require.Zero(t, source.tokenValue(t, out.senderBefore.token).Cmp(big.NewInt(100)))
		require.Zero(t, source.tokenValue(t, out.sender.token).Cmp(big.NewInt(90)), "debited 0x0a")
	})
	t.Run("ordinary_control_destination_reexecutes_the_original", func(t *testing.T) {
		// Upstream executes a delivered cross-shard ESDTTransfer original
		// again on the receiver's shard and credits it there (vm-common
		// esdtTransfer.go L153-159): the reason a source failure must never
		// be delivered.
		signer := claudeP0NodeOf(t, 0, false)
		tx, _, _ := claudeP0Transfer(t, signer)
		destination := claudeP0NodeOf(t, 1, false)
		out := destination.process(t, tx, 0, 1, false)
		t.Logf("ordinary destination: code=%v err=%v", out.code, out.err)
		require.Equal(t, vmcommon.Ok, out.code)
		require.NoError(t, out.err)
		require.Nil(t, out.receiverBefore.token)
		require.NotNil(t, out.recvr.token, "the receiver is credited")
	})
}
