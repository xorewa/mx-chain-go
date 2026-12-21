package processing_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-68 I2, Rev17 F3: the two PROTECTED_ORIGINAL rows,
// txProcessor.processDRWAOriginal and processDRWAHolderDecisionOriginal
// (process/transaction/drwaOriginalValidation.go), executed on the shard node
// the factory's own block-processor creator constructs: newShardBlockProcessor
// installs the native direct-holder owner (blockProcessorCreator.go L332-339)
// into the smart-contract processor of the transaction processor it creates
// with the node's native validation source (L381-405), and hands that
// transaction processor to the scheduled-transactions handler (L408), where
// these tests take it. Every transaction is the node's own: signed with the
// factory's transaction signing providers, processed by that transaction
// processor over the node's account store.
//
// Expected outcomes before owner entry 331, option E' (since then these
// cases take upstream's path; see TestQualSP268ProtectedOriginalRouteOnTheFactoryShard),
// fixed from the routes' code before any run:
//   - an original the route selects whose bytes do not authenticate (another
//     chain, a signature of another message) is refused at
//     drwaOriginalValidation.go L106-110 / L52-56 with UserError and
//     ErrTransactionNotExecutable wrapping ErrLeaseOriginalNotAuthenticated,
//     before any account is written: the journal is empty at the refusal and
//     the committed root, the sender's nonce, balance and token are unchanged;
//   - a holder decision original that is relayed, or whose receiver is on
//     another shard, is refused at L43-47 with ExecutionFailed and the bare
//     vm.ErrDRWAExecution, before authentication and before any write;
//   - an authenticated original the installed owner does not admit is not
//     applied: the supply original is an ordinary failed transaction whose
//     native fee the executor charges (L87-91: the executor owns payment and
//     nonce) and no token is credited; the holder decision is refused with
//     ExecutionFailed, vm.ErrDRWAExecution and ErrHolderDecisionAdmission, the
//     class the native preprocessor stops the block on
//     (process/block/preprocess/transactions.go L1378-1380);
//   - the node without DRWA does not give any of these refusals.
//
// The value route of processDRWAOriginal (an ESDTTransfer of a regulated
// token) is not selected on this node: the shard classification admits a
// registry member only with its canonical final registration record
// (process/drwa/registrySettlement.go L99-127), which an in-process world does
// not produce. The route is executed through the owner's other selection, the
// reserved initial-supply original (process/drwa/nativeInitialSupplyOwner.go
// L188-215), which needs no registered token.

type qualSP268OriginalNode struct {
	txs     process.TransactionProcessor
	user    *state.AccountsDB
	shards  *mock.MultipleShardsCoordinatorMock
	signer  func(tx *transaction.Transaction) ([]byte, func([]byte) []byte)
	message func(tx *transaction.Transaction) []byte
	begin   func()
	// moveGas is the node's own economics: the gas of the transaction's
	// move-balance part (BLOCKABORT cases).
	moveGas func(tx *transaction.Transaction) uint64
	// txFee is the creator's economics fee for an ordinary failed transaction.
	txFee func(tx *transaction.Transaction) *big.Int
	// execution is the execution classification the creator retained
	// (option E'), nil on the node without DRWA.
	execution process.TxTypeHandler
	// bp is the block processor the creator built.
	bp process.BlockProcessor
}

func qualSP268OriginalNodeOf(t *testing.T, deployed, synthetic bool) *qualSP268OriginalNode {
	t.Helper()
	shards := mock.NewMultiShardsCoordinatorMock(2)
	args := components.GetProcessComponentsFactoryArgs(shards)
	t.Cleanup(func() { _ = args.State.Close() })
	pcf, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	created, err := pcf.Create()
	require.NoError(t, err)
	t.Cleanup(func() { _ = created.Close() })
	user := processComp.SP268OriginalWorld(t, pcf, deployed, synthetic)
	var txs process.TransactionProcessor
	scheduled := &testscommon.ScheduledTxsExecutionStub{SetTransactionProcessorCalled: func(created process.TransactionProcessor) { txs = created }}
	bp, _, err := pcf.NewBlockProcessor(&testscommon.RequestHandlerStub{}, &processMocks.ForkDetectorStub{}, &mock.EpochStartTriggerStub{},
		&mock.BoostrapStorerStub{}, &testscommon.ValidatorStatisticsProcessorStub{}, &mock.HeaderValidatorStub{}, &mock.BlockTrackerStub{},
		&mock.PendingMiniBlocksHandlerStub{}, &sync.RWMutex{}, scheduled, &testscommon.ProcessedMiniBlocksTrackerStub{},
		&testscommon.ReceiptsRepositoryStub{}, &testscommon.BlockProcessingCutoffStub{}, &testscommon.MissingTrieNodesNotifierStub{},
		&testscommon.SentSignatureTrackerStub{}, &processMocks.ExecutionManagerMock{})
	require.NoError(t, err)
	require.NotNil(t, bp)
	t.Cleanup(func() { _ = bp.Close() })
	require.NotNil(t, txs, "the creator handed its transaction processor to the scheduled-transactions handler")
	// The metachain ESDT system contract is on the metachain, every other
	// address on this shard unless a case moves one.
	shards.ComputeIdCalled = func(address []byte) uint32 {
		if bytes.Equal(address, core.ESDTSCAddress) {
			return core.MetachainShardId
		}
		return shards.CurrentShard
	}
	return &qualSP268OriginalNode{txs: txs, user: user, shards: shards,
		signer: func(tx *transaction.Transaction) ([]byte, func([]byte) []byte) {
			return processComp.SP268OriginalSigner(t, pcf, tx)
		},
		message:   func(tx *transaction.Transaction) []byte { return processComp.SP268OriginalMessage(t, pcf, tx) },
		begin:     func() { processComp.SP268OriginalBegin(t, pcf, 12, 440) },
		moveGas:   func(tx *transaction.Transaction) uint64 { return args.CoreData.EconomicsData().ComputeGasLimit(tx) },
		txFee:     func(tx *transaction.Transaction) *big.Int { return args.CoreData.EconomicsData().ComputeTxFee(tx) },
		execution: processComp.ClaudeSixEExecutionClassifier(pcf),
		bp:        bp,
	}
}

const qualSP268OriginalToken = "RWAF-abcdef"

type qualSP268OriginalAccount struct {
	nonce   uint64
	balance string
	token   []byte
}

func (n *qualSP268OriginalNode) account(t *testing.T, address []byte) qualSP268OriginalAccount {
	t.Helper()
	loaded, err := n.user.GetExistingAccount(address)
	require.NoError(t, err)
	account := loaded.(state.UserAccountHandler)
	token, _, err := account.RetrieveValue(append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), qualSP268OriginalToken...))
	if errors.Is(err, state.ErrNilTrie) && len(account.GetRootHash()) == 0 {
		// The account has no data trie in this state: the key is absent.
		token, err = nil, nil
	}
	require.NoError(t, err)
	return qualSP268OriginalAccount{nonce: account.GetNonce(), balance: account.GetBalance().String(), token: bytes.Clone(token)}
}

func (n *qualSP268OriginalNode) fund(t *testing.T, address []byte) {
	t.Helper()
	loaded, err := n.user.LoadAccount(address)
	require.NoError(t, err)
	account := loaded.(state.UserAccountHandler)
	require.NoError(t, account.AddToBalance(new(big.Int).Exp(big.NewInt(10), big.NewInt(20), nil)))
	require.NoError(t, n.user.SaveAccount(account))
}

type qualSP268OriginalCase struct {
	otherChain, otherMessage, relayed, receiverOnOtherShard, toSelf bool
	// gasLimit, when set, replaces the default limit from the move gas.
	gasLimit func(moveGas uint64) uint64
}

type qualSP268OriginalOutcome struct {
	code                vmcommon.ReturnCode
	err                 error
	journal             int
	start, root         []byte
	sender, relayer     []byte
	receiver            []byte
	before, after       qualSP268OriginalAccount
	relayerBefore       qualSP268OriginalAccount
	relayerAfter        qualSP268OriginalAccount
	receiverBeforeAfter [2]qualSP268OriginalAccount
	fee                 *big.Int
}

// run funds a new sender (and relayer), commits, begins the block, signs and
// processes the original, reads the journal at once, then commits.
func (n *qualSP268OriginalNode) run(t *testing.T, data string, c qualSP268OriginalCase) qualSP268OriginalOutcome {
	t.Helper()
	tx := &transaction.Transaction{Nonce: 0, RcvAddr: append(make([]byte, 31), 0x44), GasLimit: 5_000_000, Data: []byte(data)}
	sender, sign := n.signer(tx)
	if c.toSelf {
		tx.RcvAddr = sender
	}
	n.fund(t, sender)
	n.fund(t, tx.RcvAddr)
	var signRelayer func([]byte) []byte
	if c.relayed {
		tx.RelayerAddr, signRelayer = n.signer(&transaction.Transaction{})
		n.fund(t, tx.RelayerAddr)
		tx.GasLimit += 50_000
	}
	if c.gasLimit != nil {
		tx.GasLimit = c.gasLimit(n.moveGas(tx))
	}
	if c.receiverOnOtherShard {
		receiver := bytes.Clone(tx.RcvAddr)
		previous := n.shards.ComputeIdCalled
		n.shards.ComputeIdCalled = func(address []byte) uint32 {
			if bytes.Equal(address, receiver) {
				return 1
			}
			return previous(address)
		}
	}
	start, err := n.user.Commit()
	require.NoError(t, err)
	n.begin()
	if c.otherChain {
		tx.ChainID = []byte("another chain")
	}
	message := n.message(tx)
	tx.Signature = sign(message)
	if c.otherMessage {
		tx.Signature = sign(append([]byte("another message "), message...))
	}
	if c.relayed {
		tx.RelayerSignature = signRelayer(message)
	}
	out := qualSP268OriginalOutcome{start: start, sender: sender, receiver: bytes.Clone(tx.RcvAddr), before: n.account(t, sender), relayer: tx.RelayerAddr, fee: n.txFee(tx)}
	if c.relayed {
		out.relayerBefore = n.account(t, tx.RelayerAddr)
	}
	out.receiverBeforeAfter[0] = n.account(t, tx.RcvAddr)
	out.code, out.err = n.txs.ProcessTransaction(tx)
	out.journal = n.user.JournalLen()
	out.root, err = n.user.Commit()
	require.NoError(t, err)
	out.after = n.account(t, sender)
	if c.relayed {
		out.relayerAfter = n.account(t, tx.RelayerAddr)
	}
	out.receiverBeforeAfter[1] = n.account(t, tx.RcvAddr)
	return out
}

// The unselected JSON route may still be an ordinary failed transaction.
// Pin its nonce, full fee and lack of token or receiver effect on both nodes.
func (o qualSP268OriginalOutcome) requireExactFailedFee(t *testing.T) {
	t.Helper()
	require.Equal(t, vmcommon.UserError, o.code)
	require.Truef(t, o.err == process.ErrFailedTransaction, "ordinary failed transaction (err=%v)", o.err)
	require.Equal(t, o.before.nonce+1, o.after.nonce, "the sender's nonce is consumed")
	accountsBalance := func(a qualSP268OriginalAccount) *big.Int {
		value, ok := new(big.Int).SetString(a.balance, 10)
		require.True(t, ok)
		return value
	}
	payerBefore, payerAfter := accountsBalance(o.before), accountsBalance(o.after)
	if len(o.relayer) != 0 {
		payerBefore, payerAfter = accountsBalance(o.relayerBefore), accountsBalance(o.relayerAfter)
		require.Equal(t, o.before.balance, o.after.balance, "the relayed sender pays nothing")
	}
	require.Equal(t, o.fee, new(big.Int).Sub(payerBefore, payerAfter), "the payer is charged exactly the failed transaction's fee")
	require.Equal(t, o.before.token, o.after.token, "no token effect")
	if !bytes.Equal(o.sender, o.receiver) {
		require.Equal(t, o.receiverBeforeAfter[0], o.receiverBeforeAfter[1], "the receiver is unchanged")
	}
}

// qualSP268RequireUpstream: the same case on a DRWA node and on the node
// without DRWA leaves the same observable outcome. Fresh senders differ, so
// accounts are compared by their change.
func qualSP268RequireUpstream(t *testing.T, want, got qualSP268OriginalOutcome) {
	t.Helper()
	require.Equal(t, want.code, got.code)
	require.Equal(t, fmt.Sprint(want.err), fmt.Sprint(got.err))
	require.False(t, errors.Is(got.err, vm.ErrDRWAExecution))
	require.False(t, errors.Is(got.err, nativeTx.ErrLeaseOriginalNotAuthenticated), "not selected as a DRWA original")
	balance := func(a qualSP268OriginalAccount) *big.Int {
		value, ok := new(big.Int).SetString(a.balance, 10)
		if !ok {
			return big.NewInt(0)
		}
		return value
	}
	delta := func(before, after qualSP268OriginalAccount) string {
		return fmt.Sprintf("nonce+%d balance%+d token=%x->%x", after.nonce-before.nonce,
			new(big.Int).Sub(balance(after), balance(before)), before.token, after.token)
	}
	require.Equal(t, delta(want.before, want.after), delta(got.before, got.after), "sender")
	require.Equal(t, delta(want.relayerBefore, want.relayerAfter), delta(got.relayerBefore, got.relayerAfter), "relayer")
	require.Equal(t, delta(want.receiverBeforeAfter[0], want.receiverBeforeAfter[1]),
		delta(got.receiverBeforeAfter[0], got.receiverBeforeAfter[1]), "receiver")
	if want.err == process.ErrFailedTransaction || got.err == process.ErrFailedTransaction {
		want.requireExactFailedFee(t)
		got.requireExactFailedFee(t)
	}
}

// Owner entry 331, option E': the call data of these cases names no token
// ("DRWASupplyChange@<identifier>@0a": the first argument is not a supply
// action record; "<decision>@01@02": not a decision record), so neither
// classification of the shard the creator built selects the original
// (process/drwa/nativeCarrierTxTypes.go regulatedOriginal) and every case is
// the node without DRWA's outcome. Before option E' these cases reached
// processDRWAOriginal / processDRWAHolderDecisionOriginal on their name alone.
// This harness's internal marshaller is JSON
// (testscommon/components/components.go:56), which no native record frame
// decodes with, so on it no original names a token; the selected routes,
// their authentication refusals and their ordinary failures are pinned on a
// protobuf harness built from the same creator functions
// (TestQualClaudeSixEPrimeRegisteredTokenIsSelected) and through the real
// transaction processor in process/drwa (qual_claude_r31_p3_original_test.go,
// qual_r41_holder_native_original_refusal_test.go,
// qual_claude_holder_original_synthetic_test.go).
func TestQualSP268ProtectedOriginalRouteOnTheFactoryShard(t *testing.T) {
	supply := drwa.NativeInitialSupplyFunctionName + "@" + hex.EncodeToString([]byte(qualSP268OriginalToken)) + "@0a"
	for name, c := range map[string]qualSP268OriginalCase{
		"another_chain":                {toSelf: true, otherChain: true},
		"signature_of_another_message": {toSelf: true, otherMessage: true},
		"authenticated":                {toSelf: true},
	} {
		c := c
		t.Run(name, func(t *testing.T) {
			want := qualSP268OriginalNodeOf(t, false, false).run(t, supply, c)
			for _, synthetic := range []bool{false, true} {
				got := qualSP268OriginalNodeOf(t, true, synthetic).run(t, supply, c)
				t.Logf("synthetic=%v code=%v err=%v; without DRWA code=%v err=%v", synthetic, got.code, got.err, want.code, want.err)
				qualSP268RequireUpstream(t, want, got)
			}
		})
	}
}

// The holder decision originals on the classified synthetic node whose
// creator reserves them (option E': see above).
func TestQualSP268ProtectedHolderDecisionOriginalOnTheFactoryShard(t *testing.T) {
	decision := drwa.NativeHolderEligibilityFunction + "@01@02"
	for name, c := range map[string]qualSP268OriginalCase{
		"another_chain":                   {otherChain: true},
		"signature_of_another_message":    {otherMessage: true},
		"relayed":                         {relayed: true},
		"relayed_from_another_chain":      {relayed: true, otherChain: true},
		"relayed_signing_another_text":    {relayed: true, otherMessage: true},
		"receiver_on_other_shard":         {receiverOnOtherShard: true},
		"receiver_on_other_shard_chain":   {receiverOnOtherShard: true, otherChain: true},
		"authenticated_without_admission": {},
		"move_balance_gas_only":           {gasLimit: func(move uint64) uint64 { return move }},
	} {
		c := c
		t.Run(name, func(t *testing.T) {
			want := qualSP268OriginalNodeOf(t, false, false).run(t, decision, c)
			got := qualSP268OriginalNodeOf(t, true, true).run(t, decision, c)
			t.Logf("code=%v err=%v; without DRWA code=%v err=%v", got.code, got.err, want.code, want.err)
			qualSP268RequireUpstream(t, want, got)
		})
	}
}
