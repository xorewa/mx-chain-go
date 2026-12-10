package processing_test

import (
	"bytes"
	"encoding/hex"
	"errors"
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
// Expected outcomes, fixed from the routes' code before any run:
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
		message: func(tx *transaction.Transaction) []byte { return processComp.SP268OriginalMessage(t, pcf, tx) },
		begin:   func() { processComp.SP268OriginalBegin(t, pcf, 12, 440) },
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
}

type qualSP268OriginalOutcome struct {
	code                vmcommon.ReturnCode
	err                 error
	journal             int
	start, root         []byte
	sender, relayer     []byte
	before, after       qualSP268OriginalAccount
	relayerBefore       qualSP268OriginalAccount
	relayerAfter        qualSP268OriginalAccount
	receiverBeforeAfter [2]qualSP268OriginalAccount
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
	out := qualSP268OriginalOutcome{start: start, sender: sender, before: n.account(t, sender), relayer: tx.RelayerAddr}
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

// requireRefusedUnwritten: the refusal is exactly the expected one and
// nothing was written by it.
func (o qualSP268OriginalOutcome) requireRefusedUnwritten(t *testing.T, code vmcommon.ReturnCode) {
	t.Helper()
	require.Equal(t, code, o.code)
	require.Zero(t, o.journal, "nothing is written at the refusal")
	require.Equal(t, o.start, o.root, "the committed root is unchanged")
	require.Equal(t, o.before, o.after, "the sender's nonce, balance and token are unchanged")
	require.Equal(t, o.relayerBefore, o.relayerAfter, "the relayer is unchanged")
	require.Equal(t, o.receiverBeforeAfter[0], o.receiverBeforeAfter[1], "the receiver is unchanged")
}

const qualSP268NotAuthenticated = "transaction is not executable and gas will not be consumed: DRWA lease-bound original not authenticated at execution"

func (o qualSP268OriginalOutcome) requireNotAuthenticated(t *testing.T, cause string) {
	t.Helper()
	require.EqualError(t, o.err, qualSP268NotAuthenticated+cause)
	require.ErrorIs(t, o.err, process.ErrTransactionNotExecutable)
	require.ErrorIs(t, o.err, nativeTx.ErrLeaseOriginalNotAuthenticated)
	require.False(t, errors.Is(o.err, vm.ErrDRWAExecution), "a property of the transaction's bytes, never an execution fault")
	o.requireRefusedUnwritten(t, vmcommon.UserError)
}

// processDRWAOriginal, through the reserved initial-supply original (a holder
// original to itself, DRWASupplyChange@token@amount).
func TestQualSP268ProtectedOriginalRouteOnTheFactoryShard(t *testing.T) {
	supply := drwa.NativeInitialSupplyFunctionName + "@" + hex.EncodeToString([]byte(qualSP268OriginalToken)) + "@0a"
	t.Run("another_chain", func(t *testing.T) {
		qualSP268OriginalNodeOf(t, true, false).run(t, supply, qualSP268OriginalCase{toSelf: true, otherChain: true}).requireNotAuthenticated(t, "")
	})
	t.Run("signature_of_another_message", func(t *testing.T) {
		qualSP268OriginalNodeOf(t, true, false).run(t, supply, qualSP268OriginalCase{toSelf: true, otherMessage: true}).
			requireNotAuthenticated(t, ": ed25519: invalid signature")
	})
	t.Run("the_same_route_on_the_classified_synthetic_node", func(t *testing.T) {
		qualSP268OriginalNodeOf(t, true, true).run(t, supply, qualSP268OriginalCase{toSelf: true, otherChain: true}).requireNotAuthenticated(t, "")
	})
	t.Run("authenticated_without_supply_admission", func(t *testing.T) {
		out := qualSP268OriginalNodeOf(t, true, false).run(t, supply, qualSP268OriginalCase{toSelf: true})
		require.Equal(t, vmcommon.UserError, out.code)
		require.True(t, out.err == process.ErrFailedTransaction, "an ordinary failed transaction (err=%v)", out.err)
		require.Nil(t, out.before.token)
		require.Nil(t, out.after.token, "no supply is credited")
		require.Equal(t, out.before.nonce+1, out.after.nonce, "the executor's native payment: the nonce")
		before, _ := new(big.Int).SetString(out.before.balance, 10)
		after, _ := new(big.Int).SetString(out.after.balance, 10)
		require.Equal(t, -1, after.Cmp(before), "the executor's native payment: the fee")
	})
	t.Run("node_without_DRWA", func(t *testing.T) {
		for _, c := range []qualSP268OriginalCase{{toSelf: true, otherChain: true}, {toSelf: true, otherMessage: true}} {
			out := qualSP268OriginalNodeOf(t, false, false).run(t, supply, c)
			require.NoError(t, out.err, "the node without DRWA has no such refusal")
			require.Equal(t, vmcommon.Ok, out.code)
			require.Nil(t, out.after.token)
		}
	})
}

// processDRWAHolderDecisionOriginal, on the classified synthetic node whose
// creator reserves the holder decision originals.
func TestQualSP268ProtectedHolderDecisionOriginalOnTheFactoryShard(t *testing.T) {
	decision := drwa.NativeHolderEligibilityFunction + "@01@02"
	t.Run("another_chain", func(t *testing.T) {
		qualSP268OriginalNodeOf(t, true, true).run(t, decision, qualSP268OriginalCase{otherChain: true}).requireNotAuthenticated(t, "")
	})
	t.Run("signature_of_another_message", func(t *testing.T) {
		qualSP268OriginalNodeOf(t, true, true).run(t, decision, qualSP268OriginalCase{otherMessage: true}).
			requireNotAuthenticated(t, ": ed25519: invalid signature")
	})
	// A relayed decision is refused before authentication: also when its bytes
	// do not authenticate, it is the route's refusal, never
	// ErrTransactionNotExecutable (the relayed check at L43 is distinguished
	// from the relayed checks after authentication, L59 and the owner's).
	for name, c := range map[string]qualSP268OriginalCase{
		"relayed":                       {relayed: true},
		"relayed_from_another_chain":    {relayed: true, otherChain: true},
		"relayed_signing_another_text":  {relayed: true, otherMessage: true},
		"receiver_on_other_shard":       {receiverOnOtherShard: true},
		"receiver_on_other_shard_chain": {receiverOnOtherShard: true, otherChain: true},
	} {
		c := c
		t.Run(name, func(t *testing.T) {
			out := qualSP268OriginalNodeOf(t, true, true).run(t, decision, c)
			require.Truef(t, out.err == vm.ErrDRWAExecution, "the bare route refusal, before authentication (err=%v)", out.err)
			out.requireRefusedUnwritten(t, vmcommon.ExecutionFailed)
		})
	}
	t.Run("authenticated_without_admission", func(t *testing.T) {
		out := qualSP268OriginalNodeOf(t, true, true).run(t, decision, qualSP268OriginalCase{})
		require.Equal(t, vmcommon.ExecutionFailed, out.code)
		require.EqualError(t, out.err, vm.ErrDRWAExecution.Error()+"\n"+drwa.ErrHolderDecisionAdmission.Error())
		require.ErrorIs(t, out.err, vm.ErrDRWAExecution)
		require.ErrorIs(t, out.err, drwa.ErrHolderDecisionAdmission)
	})
	t.Run("node_without_DRWA", func(t *testing.T) {
		for _, c := range []qualSP268OriginalCase{{otherChain: true}, {otherMessage: true}} {
			out := qualSP268OriginalNodeOf(t, false, false).run(t, decision, c)
			require.NoError(t, out.err, "the node without DRWA has no such refusal")
		}
	})
}
