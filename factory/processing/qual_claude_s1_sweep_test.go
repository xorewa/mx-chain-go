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
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm"
)

// ErrDRWAExecution sweep S1 (18 Dec), route 1: txProcessor.processDRWAOriginal
// on its source side, on the shard nodes the factory's own block processor
// creator constructs (the SP2-68 harness), with the production owner wiring
// of factory/processing/drwaDirectHolderOwner.go L66-93. The only stand-in is
// the registered-token precondition (ClaudeS1RegisteredToken).
//
// Expected, fixed from the code before the run: every selected same-shard
// original of a registered token that user bytes can form is refused inside
// the owner before any native effect and leaves the owner as an ordinary
// refusal (process/drwa/directHolderNativeOwner.go L250-254 maps it to
// ErrDRWADirectHolderRefused; processorV2/drwaDirectHolderOwner.go L125-129
// turns that into a UserError VM output; processV2.go L1062-1067 fails the
// transaction natively). The result is UserError and ErrFailedTransaction,
// the payer's nonce and fee are charged, no token moves, and the error chain
// never contains vm.ErrDRWAExecution (the class that stops the block,
// process/block/preprocess/transactions.go L960-962, L1313, L1378-1380).
//
// For the plain FT the refusal point on this node is the direct route's gate
// charge: the native holder policy has no route-policy owner
// (holderNativeInstallation.go L46 constructs it without one, nothing assigns
// it, L268 refuses), which TestQualClaudeS1HolderRoutePolicyOwnerAbsent pins.

const claudeS1Token = "RWAF-abcdef"

type claudeS1Node struct {
	txs     process.TransactionProcessor
	user    *state.AccountsDB
	shards  *mock.MultipleShardsCoordinatorMock
	sign    func(tx *transaction.Transaction) ([]byte, func([]byte) []byte)
	msg     func(tx *transaction.Transaction) []byte
	begin   func()
	moveGas func(tx *transaction.Transaction) uint64
	txFee   func(tx *transaction.Transaction) *big.Int
	route   func() (bool, bool)
	guard   func(account state.UserAccountHandler, guardian []byte) error
}

// claudeS1NodeOf builds the DRWA deployment's shard node, or with plain the
// same harness's node without DRWA (owner entry 331, option E' comparisons).
func claudeS1NodeOf(t *testing.T, synthetic bool, plain ...bool) *claudeS1Node {
	t.Helper()
	deployed := len(plain) == 0 || !plain[0]
	shards := mock.NewMultiShardsCoordinatorMock(2)
	args := components.GetProcessComponentsFactoryArgs(shards)
	t.Cleanup(func() { _ = args.State.Close() })
	pcf, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	created, err := pcf.Create()
	require.NoError(t, err)
	t.Cleanup(func() { _ = created.Close() })
	user := processComp.SP268OriginalWorld(t, pcf, deployed, synthetic && deployed)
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
	if deployed {
		processComp.ClaudeS1RegisteredToken(pcf, claudeS1Token)
	}
	shards.ComputeIdCalled = func(address []byte) uint32 {
		if bytes.Equal(address, core.ESDTSCAddress) {
			return core.MetachainShardId
		}
		return shards.CurrentShard
	}
	return &claudeS1Node{txs: txs, user: user, shards: shards,
		sign: func(tx *transaction.Transaction) ([]byte, func([]byte) []byte) {
			return processComp.SP268OriginalSigner(t, pcf, tx)
		},
		msg:     func(tx *transaction.Transaction) []byte { return processComp.SP268OriginalMessage(t, pcf, tx) },
		begin:   func() { processComp.SP268OriginalBegin(t, pcf, 12, 440) },
		moveGas: func(tx *transaction.Transaction) uint64 { return processComp.ClaudeS1MoveGas(pcf, tx) },
		txFee:   func(tx *transaction.Transaction) *big.Int { return processComp.ClaudeS1TxFee(pcf, tx) },
		route:   func() (bool, bool) { return processComp.ClaudeS1HolderRoutePolicy(pcf) },
		guard: func(account state.UserAccountHandler, guardian []byte) error {
			return processComp.ClaudeS1GuardAccount(pcf, account, guardian)
		},
	}
}

type claudeS1Account struct {
	nonce   uint64
	balance string
	token   []byte
	root    []byte
}

func (n *claudeS1Node) account(t *testing.T, address []byte) claudeS1Account {
	t.Helper()
	loaded, err := n.user.GetExistingAccount(address)
	if errors.Is(err, state.ErrAccNotFound) {
		return claudeS1Account{}
	}
	require.NoError(t, err)
	account := loaded.(state.UserAccountHandler)
	token, _, err := account.RetrieveValue(append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), claudeS1Token...))
	if errors.Is(err, state.ErrNilTrie) && len(account.GetRootHash()) == 0 {
		token, err = nil, nil
	}
	require.NoError(t, err)
	return claudeS1Account{nonce: account.GetNonce(), balance: account.GetBalance().String(), token: bytes.Clone(token),
		root: bytes.Clone(account.GetRootHash())}
}

func (n *claudeS1Node) fund(t *testing.T, address []byte) {
	t.Helper()
	loaded, err := n.user.LoadAccount(address)
	require.NoError(t, err)
	account := loaded.(state.UserAccountHandler)
	require.NoError(t, account.AddToBalance(new(big.Int).Exp(big.NewInt(10), big.NewInt(20), nil)))
	require.NoError(t, n.user.SaveAccount(account))
}

type claudeS1Case struct {
	data    func(sender []byte) string
	toSelf  bool
	relayed bool
	// exactMoveGas sets the gas limit to the native move gas alone, so the
	// builtin receives GasProvided 0 (processorV2 prepareGasProvided).
	exactMoveGas bool
	// value is the transaction's EGLD value (nil: zero).
	value *big.Int
	// receiverOtherShard places the receiver on shard 1.
	receiverOtherShard bool
	// guarded makes the sender a guarded account with an active guardian
	// and signs a guarded transaction (version 2, guarded option, guardian
	// address and co-signature), as such a user must.
	guarded bool
}

type claudeS1Outcome struct {
	fee                  *big.Int
	selected             bool
	code                 vmcommon.ReturnCode
	err                  error
	payer                []byte
	senderBefore, sender claudeS1Account
	payerBefore, payerAt claudeS1Account
	recvBefore, recv     claudeS1Account
}

func (n *claudeS1Node) run(t *testing.T, c claudeS1Case) claudeS1Outcome {
	t.Helper()
	tx := &transaction.Transaction{Nonce: 0, RcvAddr: bytes.Repeat([]byte{0x55}, 32), GasLimit: 5_000_000, Value: c.value}
	tx.Data = []byte(c.data(nil))
	sender, sign := n.sign(tx)
	if c.toSelf {
		tx.RcvAddr = sender
	}
	tx.Data = []byte(c.data(sender))
	n.fund(t, sender)
	payer := sender
	var signRelayer func([]byte) []byte
	if c.relayed {
		tx.RelayerAddr, signRelayer = n.sign(&transaction.Transaction{})
		n.fund(t, tx.RelayerAddr)
		payer = tx.RelayerAddr
		tx.GasLimit += 50_000
	}
	var signGuardian func([]byte) []byte
	if c.guarded {
		tx.GuardianAddr, signGuardian = n.sign(&transaction.Transaction{})
		tx.Version, tx.Options = 2, transaction.MaskGuardedTransaction
		loaded, err := n.user.LoadAccount(sender)
		require.NoError(t, err)
		require.NoError(t, n.guard(loaded.(state.UserAccountHandler), tx.GuardianAddr))
		require.NoError(t, n.user.SaveAccount(loaded))
	}
	if c.exactMoveGas {
		tx.GasLimit = n.moveGas(tx)
	}
	if c.receiverOtherShard {
		receiver := bytes.Clone(tx.RcvAddr)
		previous := n.shards.ComputeIdCalled
		n.shards.ComputeIdCalled = func(address []byte) uint32 {
			if bytes.Equal(address, receiver) {
				return 1
			}
			return previous(address)
		}
	}
	_, err := n.user.Commit()
	require.NoError(t, err)
	n.begin()
	message := n.msg(tx)
	tx.Signature = sign(message)
	if c.relayed {
		tx.RelayerSignature = signRelayer(message)
	}
	if c.guarded {
		tx.GuardianSignature = signGuardian(message)
	}
	sel := claudeS1Selector(t, n.txs)
	selected := sel.SelectDRWADirectHolderOriginal(tx)
	out := claudeS1Outcome{selected: selected, payer: payer, senderBefore: n.account(t, sender), payerBefore: n.account(t, payer), recvBefore: n.account(t, tx.RcvAddr)}
	out.fee = n.txFee(tx)
	out.code, out.err = n.txs.ProcessTransaction(tx)
	_, err = n.user.Commit()
	require.NoError(t, err)
	out.sender, out.payerAt, out.recv = n.account(t, sender), n.account(t, payer), n.account(t, tx.RcvAddr)
	return out
}

// claudeS1Selector reads (test only) the smart-contract processor the
// creator gave the transaction processor, the one processTransaction asks at
// process/transaction/shardProcess.go L304-310, to show that the case is
// selected by the DRWA owner and does not take the ordinary builtin path.
func claudeS1Selector(t *testing.T, txs process.TransactionProcessor) interface {
	SelectDRWADirectHolderOriginal(*transaction.Transaction) bool
} {
	t.Helper()
	base := reflect.ValueOf(txs).Elem().FieldByName("baseTxProcessor").Elem().FieldByName("scProcessor")
	sc := reflect.NewAt(base.Type(), unsafe.Pointer(base.UnsafeAddr())).Elem().Interface()
	selector, ok := sc.(interface {
		SelectDRWADirectHolderOriginal(*transaction.Transaction) bool
	})
	require.True(t, ok, "the creator's smart-contract processor has the DRWA original selector")
	return selector
}

func (o claudeS1Outcome) requireOrdinaryFailure(t *testing.T) {
	t.Helper()
	require.True(t, o.selected, "the DRWA owner selects the original (route 1, not the ordinary builtin)")
	require.False(t, errors.Is(o.err, vm.ErrDRWAExecution), "never the class that stops the block (err=%v)", o.err)
	require.Equal(t, vmcommon.UserError, o.code)
	require.True(t, o.err == process.ErrFailedTransaction, "an ordinary failed transaction (err=%v)", o.err)
	require.Equal(t, o.senderBefore.nonce+1, o.sender.nonce, "the native payment: the sender's nonce")
	before, _ := new(big.Int).SetString(o.payerBefore.balance, 10)
	after, _ := new(big.Int).SetString(o.payerAt.balance, 10)
	require.Equal(t, -1, after.Cmp(before), "the native payment: the payer's fee")
	require.Nil(t, o.sender.token, "no token is debited")
	require.Equal(t, o.recvBefore.token, o.recv.token, "no token is credited")
}

func claudeS1Transfer(amount string) func([]byte) string {
	return func([]byte) string {
		return core.BuiltInFunctionESDTTransfer + "@" + hex.EncodeToString([]byte(claudeS1Token)) + "@" + amount
	}
}

func TestQualClaudeS1SameShardRegisteredOriginalIsOrdinaryFailure(t *testing.T) {
	cases := map[string]claudeS1Case{
		"plain_ft":                        {data: claudeS1Transfer("0a")},
		"relayed_v3_ft":                   {data: claudeS1Transfer("0a"), relayed: true},
		"guarded_ft":                      {data: claudeS1Transfer("0a"), guarded: true},
		"ft_to_self":                      {data: claudeS1Transfer("0a"), toSelf: true},
		"ft_gas_exactly_move_gas":         {data: claudeS1Transfer("0a"), exactMoveGas: true},
		"ft_amount_above_record_width":    {data: claudeS1Transfer(hex.EncodeToString(bytes.Repeat([]byte{0xff}, 40)))},
		"ft_amount_with_leading_zero_pad": {data: claudeS1Transfer("000a")},
		"nft_transfer_self_call": {toSelf: true, data: func(sender []byte) string {
			return core.BuiltInFunctionESDTNFTTransfer + "@" + hex.EncodeToString([]byte(claudeS1Token)) + "@01@0a@" +
				hex.EncodeToString(bytes.Repeat([]byte{0x66}, 32))
		}},
		"multi_transfer_self_call_batch": {toSelf: true, data: func(sender []byte) string {
			return core.BuiltInFunctionMultiESDTNFTTransfer + "@" + hex.EncodeToString(bytes.Repeat([]byte{0x66}, 32)) +
				"@01@" + hex.EncodeToString([]byte(claudeS1Token)) + "@00@0a"
		}},
	}
	for _, synthetic := range []bool{false, true} {
		for name, c := range cases {
			c := c
			label := "deployed_" + name
			if synthetic {
				label = "classified_synthetic_" + name
			}
			t.Run(label, func(t *testing.T) {
				out := claudeS1NodeOf(t, synthetic).run(t, c)
				t.Logf("%s: selected=%v code=%v err=%v", label, out.selected, out.code, out.err)
				out.requireOrdinaryFailure(t)
			})
		}
	}
}

// The plain-FT refusal point: the installed native holder policy has no
// route-policy owner on either deployed configuration, so the gate charge of
// the direct route (directHolderRoute.go L287, directHolderNativeHost.go L78,
// holderNativeInstallation.go L268) and its restrictions (L299) always refuse
// before the native transfer. Every later DRWA exit of the local value path
// (directHolderRoute.go L316, nativeLocalValueGasPartition.go L23-28,
// directHolderNativeOwner.go L363-364, processV2.go L1078-1211 for the FT,
// drwaNativeSourceEconomics.go L38 for a relayed same-shard FT) is therefore
// unreachable on these nodes.
func TestQualClaudeS1HolderRoutePolicyOwnerAbsent(t *testing.T) {
	for _, synthetic := range []bool{false, true} {
		node := claudeS1NodeOf(t, synthetic)
		policy, route := node.route()
		t.Logf("synthetic=%v: native holder policy installed=%v, route-policy owner installed=%v", synthetic, policy, route)
		// Guard for the latent relayed-V3 same-shard FT: with a route-policy
		// owner the owner can succeed, and a relayed same-shard FT (not local,
		// processorV2/drwaDirectHolderOwner.go L139) would reach the source
		// finish's self-shard refusal (drwaNativeSourceEconomics.go L34-39,
		// pinned by TestQualClaudeS1LatentSameShardFTAtTheSourceFinishStopsTheBlock)
		// after the token moved. Installing one requires handling that case first.
		require.False(t, route, "a route-policy owner is installed (synthetic=%v): handle the relayed V3 same-shard FT as local "+
			"(or refuse it before the effect) before installing it", synthetic)
	}
}
