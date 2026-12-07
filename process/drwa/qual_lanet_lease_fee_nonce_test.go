package drwa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/guardian"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
)

// The fee-and-nonce world of the lease-bound operations (Part A L2387:
// "Native failed-transaction fee/nonce semantics remain applicable"). The
// lease worlds of Lanes E, H and S run the original through the smart-contract
// processor only. Here the SAME signed original of a lease world goes through
// the two native transaction processors that handle it on a network:
//
//   - the metachain half: upstream's metachain transaction processor
//     (NewMetaTxProcessor) built over a smart-contract processor of the same
//     world (its store, its system VM runtime, its blockchain hook), entered
//     through ProcessTransactionWithDRWA(tx, receipt);
//   - the source-shard half: upstream's shard transaction processor
//     (NewTxProcessor, through qualNativeContext) of the sender's shard, the
//     sender funded, processing the same transaction as a cross-shard call.
//
// The tests record what the processors DO (code, error, fees accumulated,
// balances, nonces, the results handed on) and pin it. The lease worlds are
// built by the other lanes' builders, unchanged; this file only adds the
// processors. qualNativeCreateTxProcessorWithOneSCExecutorWithVMs does not
// return its transaction type handler, so the one the metachain processor
// needs is built here exactly as that helper builds its own.

// lanetMeta is the metachain transaction processing of a lease world.
type lanetMeta struct {
	process func(tx *nativeTx.Transaction, receipt *nativeValidation.NativeValidationReceipt) (vmcommon.ReturnCode, error)
	fees    interface {
		GetAccumulatedFees() *big.Int
		GetDeveloperFees() *big.Int
	}
	results func() []data.TransactionHandler
	// processor is the metachain transaction processor itself, txType its
	// type handler, checkEpoch moves its flags to the world\'s header.
	processor  process.TransactionProcessor
	txType     process.TxTypeHandler
	checkEpoch func()
	econ       process.EconomicsDataHandler
}

func lanetMetaOf(t *testing.T, w *closingLeaseWorld) *lanetMeta {
	t.Helper()
	ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body).EnableEpochs
	notifier := forking.NewGenericEpochNotifier()
	guarded, err := guardian.NewGuardedAccount(&marshal.GogoProtoMarshalizer{}, notifier, qualNativeGuardianDelay)
	require.NoError(t, err)
	coordinatorMeta, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	hook, isHook := w.hook.(*hooks.BlockChainHookImpl)
	require.True(t, isHook, "the world's header-time source is its blockchain hook")
	runtime := w.runtime
	container := &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) { return runtime, nil }}
	fees := postprocess.NewFeeAccumulator()
	res, err := qualNativeCreateTxProcessorWithOneSCExecutorWithVMs(w.store, container, hook, fees, coordinatorMeta, ec, testscommon.GetDefaultRoundsConfig(),
		&sync.RWMutex{}, nil, notifier, guarded, forking.NewGenericRoundNotifier(), &testscommon.ChainHandlerStub{}, 0.5, true)
	require.NoError(t, err)
	flags, err := enablers.NewEnableEpochsHandler(ec, notifier)
	require.NoError(t, err)
	esdtTransferParser, err := parsers.NewESDTTransferParser(integrationtests.TestMarshalizer)
	require.NoError(t, err)
	txTypeHandler, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter:     qualNativeHexConverter,
		ShardCoordinator:    coordinatorMeta,
		BuiltInFunctions:    hook.GetBuiltinFunctionsContainer(),
		ArgumentParser:      parsers.NewCallArgsParser(),
		ESDTTransferParser:  esdtTransferParser,
		EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	scProcessor, isProcessor := res.NativeSC.(process.SmartContractProcessor)
	require.True(t, isProcessor)
	meta, err := nativeValidation.NewMetaTxProcessor(nativeValidation.ArgsNewMetaTxProcessor{
		Hasher:              integrationtests.TestHasher,
		Marshalizer:         integrationtests.TestMarshalizer,
		Accounts:            w.store,
		PubkeyConv:          qualNativeHexConverter,
		ShardCoordinator:    coordinatorMeta,
		ScProcessor:         scProcessor,
		TxTypeHandler:       txTypeHandler,
		EconomicsFee:        res.EconomicsHandler,
		EnableEpochsHandler: flags,
		TxVersionChecker:    versioning.NewTxVersionChecker(qualNativeMinTransactionVersion),
		GuardianChecker:     guarded,
	})
	require.NoError(t, err)
	inter := res.IntermediateTxProc.(interface {
		GetIntermediateTransactions() []data.TransactionHandler
	})
	return &lanetMeta{
		process: func(tx *nativeTx.Transaction, receipt *nativeValidation.NativeValidationReceipt) (vmcommon.ReturnCode, error) {
			notifier.CheckEpoch(w.header)
			return meta.ProcessTransactionWithDRWA(tx, receipt)
		},
		fees: fees, results: inter.GetIntermediateTransactions, econ: res.EconomicsHandler,
		processor: meta, txType: txTypeHandler, checkEpoch: func() { notifier.CheckEpoch(w.header) },
	}
}

// lanetHanded is one result the processor handed on, as recorded.
type lanetHanded struct {
	Kind     string `json:"kind"`
	Sender   string `json:"sender"`
	Receiver string `json:"receiver"`
	Value    string `json:"value"`
	GasLimit uint64 `json:"gas_limit"`
	Data     string `json:"data_prefix"`
	ToSender bool   `json:"to_original_sender"`
}

// lanetObservation is what one processor did with one transaction.
type lanetObservation struct {
	Half          string        `json:"half"`
	Case          string        `json:"case"`
	Code          string        `json:"code"`
	Err           string        `json:"error"`
	Fees          string        `json:"accumulated_fees"`
	DevFees       string        `json:"developer_fees"`
	SenderBefore  string        `json:"sender_balance_before"`
	SenderAfter   string        `json:"sender_balance_after"`
	SenderNonce   [2]uint64     `json:"sender_nonce_before_after"`
	RelayerBefore string        `json:"relayer_balance_before,omitempty"`
	RelayerAfter  string        `json:"relayer_balance_after,omitempty"`
	RelayerNonce  [2]uint64     `json:"relayer_nonce_before_after,omitempty"`
	Handed        []lanetHanded `json:"handed_on"`
	TxFee         string        `json:"tx_full_fee"`
	GasLimit      uint64        `json:"tx_gas_limit"`
	GasPrice      uint64        `json:"tx_gas_price"`
	Value         string        `json:"tx_value"`
	Relayed       bool          `json:"relayed"`
	// err is the processor's error itself.
	err error
}

func lanetAccount(t *testing.T, accounts state.AccountsAdapter, address []byte) (*big.Int, uint64) {
	t.Helper()
	account, err := accounts.LoadAccount(address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	return new(big.Int).Set(user.GetBalance()), user.GetNonce()
}

func lanetHandedOf(results []data.TransactionHandler, sender []byte) []lanetHanded {
	out := make([]lanetHanded, 0, len(results))
	for _, r := range results {
		kind := fmt.Sprintf("%T", r)
		if _, ok := r.(*smartContractResult.SmartContractResult); ok {
			kind = "scr"
		}
		d := string(r.GetData())
		if len(d) > 48 {
			d = d[:48]
		}
		value := "<nil>"
		if r.GetValue() != nil {
			value = r.GetValue().String()
		}
		out = append(out, lanetHanded{Kind: kind, Sender: hex.EncodeToString(r.GetSndAddr()), Receiver: hex.EncodeToString(r.GetRcvAddr()),
			Value: value, GasLimit: r.GetGasLimit(), Data: d, ToSender: bytes.Equal(r.GetRcvAddr(), sender)})
	}
	return out
}

func lanetCode(code vmcommon.ReturnCode) string { return code.String() }

func lanetErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// lanetMetaRun processes the world's original through the metachain half.
func lanetMetaRun(t *testing.T, label string, w *closingLeaseWorld) *lanetObservation {
	t.Helper()
	m := lanetMetaOf(t, w)
	before, nonce := lanetAccount(t, w.store, w.tx.SndAddr)
	o := &lanetObservation{Half: "metachain", Case: label, SenderBefore: before.String(), GasLimit: w.tx.GasLimit, GasPrice: w.tx.GasPrice,
		Value: w.tx.Value.String(), TxFee: m.econ.ComputeTxFee(w.tx).String(), Relayed: len(w.tx.RelayerAddr) != 0}
	o.SenderNonce[0] = nonce
	code, err := m.process(w.tx, w.receipt)
	o.Code, o.Err, o.err = lanetCode(code), lanetErr(err), err
	after, nonceAfter := lanetAccount(t, w.store, w.tx.SndAddr)
	o.SenderAfter, o.SenderNonce[1] = after.String(), nonceAfter
	o.Fees, o.DevFees = m.fees.GetAccumulatedFees().String(), m.fees.GetDeveloperFees().String()
	o.Handed = lanetHandedOf(m.results(), w.tx.SndAddr)
	return o
}

// lanetFunds is the balance each funded account of the source shard starts with.
var lanetFunds = new(big.Int).Mul(big.NewInt(1000000000000000000), big.NewInt(100))

// lanetSource is the sender's shard of a lease world: upstream's shard
// transaction processor over its own accounts, the sender (and relayer)
// funded, at the world's header epoch.
func lanetSource(t *testing.T, w *closingLeaseWorld) *qualNativeVMContext {
	t.Helper()
	ec := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body).EnableEpochs
	shardOfSender, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	self := shardOfSender.ComputeId(w.tx.SndAddr)
	require.NotEqual(t, core.MetachainShardId, self)
	source, err := sharding.NewMultiShardCoordinator(3, self)
	require.NoError(t, err)
	ctx, err := qualNativeContext(ec, source, 0.5)
	require.NoError(t, err)
	t.Cleanup(ctx.Close)
	ctx.EpochNotifier.CheckEpoch(&block.Header{Epoch: w.header.Epoch})
	fund := func(address []byte) {
		account, loadErr := ctx.Accounts.LoadAccount(address)
		require.NoError(t, loadErr)
		require.NoError(t, account.(state.UserAccountHandler).AddToBalance(lanetFunds))
		require.NoError(t, ctx.Accounts.SaveAccount(account))
	}
	fund(w.tx.SndAddr)
	if len(w.tx.RelayerAddr) != 0 {
		fund(w.tx.RelayerAddr)
	}
	_, err = ctx.Accounts.Commit()
	require.NoError(t, err)
	return ctx
}

// lanetSourceRun processes tx (the world's original or a variant of it) in
// the sender's shard.
func lanetSourceRun(t *testing.T, label string, w *closingLeaseWorld, ctx *qualNativeVMContext, tx *nativeTx.Transaction) *lanetObservation {
	t.Helper()
	before, nonce := lanetAccount(t, ctx.Accounts, tx.SndAddr)
	o := &lanetObservation{Half: "source-shard", Case: label, SenderBefore: before.String(), GasLimit: tx.GasLimit, GasPrice: tx.GasPrice,
		Value: tx.Value.String(), TxFee: ctx.EconomicsData.ComputeTxFee(tx).String(), Relayed: len(tx.RelayerAddr) != 0}
	o.SenderNonce[0] = nonce
	var relayerBefore *big.Int
	if o.Relayed {
		var relayerNonce uint64
		relayerBefore, relayerNonce = lanetAccount(t, ctx.Accounts, tx.RelayerAddr)
		o.RelayerBefore, o.RelayerNonce[0] = relayerBefore.String(), relayerNonce
	}
	feesBefore := new(big.Int).Set(ctx.TxFeeHandler.(interface{ GetAccumulatedFees() *big.Int }).GetAccumulatedFees())
	code, err := ctx.TxProcessor.ProcessTransaction(tx)
	o.Code, o.Err, o.err = lanetCode(code), lanetErr(err), err
	after, nonceAfter := lanetAccount(t, ctx.Accounts, tx.SndAddr)
	o.SenderAfter, o.SenderNonce[1] = after.String(), nonceAfter
	if o.Relayed {
		relayerAfter, relayerNonce := lanetAccount(t, ctx.Accounts, tx.RelayerAddr)
		o.RelayerAfter, o.RelayerNonce[1] = relayerAfter.String(), relayerNonce
	}
	feesAfter := ctx.TxFeeHandler.(interface{ GetAccumulatedFees() *big.Int }).GetAccumulatedFees()
	o.Fees = new(big.Int).Sub(feesAfter, feesBefore).String()
	o.DevFees = ctx.TxFeeHandler.(interface{ GetDeveloperFees() *big.Int }).GetDeveloperFees().String()
	o.Handed = lanetHandedOf(ctx.ScForwarder.(interface {
		GetIntermediateTransactions() []data.TransactionHandler
	}).GetIntermediateTransactions(), tx.SndAddr)
	return o
}

func lanetLog(t *testing.T, o *lanetObservation) {
	t.Helper()
	raw, err := json.Marshal(o)
	require.NoError(t, err)
	t.Logf("LANETFEE %s", raw)
}

// lanetCase is one lease-bound operation in one of its three forms.
type lanetCase struct {
	name  string
	world func(t *testing.T) *closingLeaseWorld
}

func lanetRelayed(build func(t *testing.T) *closingLeaseWorld) func(t *testing.T) *closingLeaseWorld {
	return func(t *testing.T) *closingLeaseWorld {
		closingLeaseRelayedOriginal = true
		defer func() { closingLeaseRelayedOriginal = false }()
		w := build(t)
		require.NotEmpty(t, w.tx.RelayerAddr)
		return w
	}
}

func lanetCases() []lanetCase {
	registration := func(change func(r *sp238Registration, accounts state.AccountsAdapter)) func(t *testing.T) *closingLeaseWorld {
		return func(t *testing.T) *closingLeaseWorld {
			r := sp238RegistrationNew(t, 1000, change)
			r.install()
			return r.w
		}
	}
	activation := func(e *sp238Entry) func(t *testing.T) *closingLeaseWorld {
		return func(t *testing.T) *closingLeaseWorld {
			w := sp238EntryNew(t, e).r.w
			require.NoError(t, InstallMetachainCarrierNames(w.builtIns))
			return w
		}
	}
	seal := func(p *sp238SProcessor) func(t *testing.T) *closingLeaseWorld {
		return func(t *testing.T) *closingLeaseWorld { return sp238SProcessorNew(t, p).r.w }
	}
	twoCertificates := func(r *sp238Registration, _ state.AccountsAdapter) {
		r.certificates.frame = qualRecordFrame(r.certificates.admission, r.certificates.possession)
	}
	return []lanetCase{
		{"registration/accepted", registration(nil)},
		{"registration/refused (a frame of two certificates)", registration(twoCertificates)},
		{"registration/relayed", lanetRelayed(registration(nil))},
		{"activation/accepted", activation(&sp238Entry{})},
		{"activation/refused (two of three shards acknowledged)", func(t *testing.T) *closingLeaseWorld { return sp238EntryNew(t, &sp238Entry{credited: 2}).r.w }},
		{"activation/relayed", lanetRelayed(activation(&sp238Entry{}))},
		{"seal/accepted", seal(&sp238SProcessor{names: true})},
		{"seal/refused (two of three shards ready)", func(t *testing.T) *closingLeaseWorld {
			return sp238SProcessorNew(t, &sp238SProcessor{names: true, credited: 2}).r.w
		}},
		{"seal/relayed", lanetRelayed(seal(&sp238SProcessor{names: true}))},
	}
}

// The metachain half: every case through NewMetaTxProcessor's
// ProcessTransactionWithDRWA.
func TestQualLanetLeaseMetachainFeeAndNonce(t *testing.T) {
	for _, c := range lanetCases() {
		t.Run(c.name, func(t *testing.T) {
			w := c.world(t)
			o := lanetMetaRun(t, c.name, w)
			lanetLog(t, o)
			lanetMetaPinned(t, c.name, o)
		})
	}
}

// The source-shard half: the same original in the sender's shard.
func TestQualLanetLeaseSourceShardFeeAndNonce(t *testing.T) {
	for _, c := range lanetCases() {
		t.Run(c.name, func(t *testing.T) {
			w := c.world(t)
			ctx := lanetSource(t, w)
			o := lanetSourceRun(t, c.name, w, ctx, w.tx)
			lanetLog(t, o)
			lanetSourcePinned(t, c.name, o)
		})
	}
}

// The guardian check of the source shard against the sender account's active
// guardian in state. The processor does not verify signatures (interception
// does); the variants change the guardian fields of the world's original, so
// what is exercised is the processor's own check of the account's guardian.
func TestQualLanetLeaseSourceShardGuardian(t *testing.T) {
	build := func(t *testing.T) (*closingLeaseWorld, *qualNativeVMContext, []byte) {
		r := sp238RegistrationNew(t, 1000, nil)
		r.install()
		w := r.w
		ctx := lanetSource(t, w)
		_, guardianPub := qualNativeAccountKeyGen.GeneratePair()
		guardianAddress, err := guardianPub.ToByteArray()
		require.NoError(t, err)
		account, err := ctx.Accounts.LoadAccount(w.tx.SndAddr)
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		require.NoError(t, ctx.GuardedAccountsHandler.SetGuardian(user.(vmcommon.UserAccountHandler), guardianAddress, nil, []byte("fixture-service")))
		user.SetCodeMetadata((&vmcommon.CodeMetadata{Guarded: true}).ToBytes())
		require.NoError(t, ctx.Accounts.SaveAccount(user))
		_, err = ctx.Accounts.Commit()
		require.NoError(t, err)
		ctx.EpochNotifier.CheckEpoch(&block.Header{Epoch: w.header.Epoch + qualNativeGuardianDelay})
		return w, ctx, guardianAddress
	}
	guardedCopy := func(tx *nativeTx.Transaction, guardianAddress []byte) *nativeTx.Transaction {
		c := *tx
		c.Version = 2
		c.Options = nativeTx.MaskGuardedTransaction
		c.GuardianAddr = bytes.Clone(guardianAddress)
		c.GuardianSignature = bytes.Repeat([]byte{1}, 64)
		return &c
	}
	for _, name := range []string{"unguarded original from a guarded account", "guarded with the active guardian", "guarded with another guardian"} {
		t.Run(name, func(t *testing.T) {
			w, ctx, guardianAddress := build(t)
			tx := w.tx
			switch name {
			case "guarded with the active guardian":
				tx = guardedCopy(w.tx, guardianAddress)
			case "guarded with another guardian":
				other := bytes.Clone(guardianAddress)
				other[31] ^= 1
				tx = guardedCopy(w.tx, other)
			}
			o := lanetSourceRun(t, "guardian/"+name, w, ctx, tx)
			lanetLog(t, o)
			lanetGuardianPinned(t, name, o)
		})
	}
}

// The pins: what the processors did in the first measured run, the
// processor's own semantics and no expectation of ours. fullFee is gas limit
// times gas price of every case's original (60000000 x 1).
const lanetFullFee = 60000000

type lanetMetaPin struct {
	code        vmcommon.ReturnCode
	drwaErr     bool   // the error is vm.ErrDRWAExecution, returned by ProcessTransactionWithDRWA
	fees        uint64 // accumulated at the metachain
	devFees     uint64 // of which the developer share
	handed      int    // results handed on
	handedGas   uint64 // gas limit carried by them, in total
	handedValue int64  // value carried by them, in total
	toSender    int    // of them, results addressed to the original\'s sender
}

var lanetMetaPins = map[string]lanetMetaPin{
	"registration/accepted": {code: vmcommon.Ok, fees: 59994561, devFees: 5999456, handed: 9},
	// On Lane E\'s head 2414c1fa69 (DEFECTS 24, ffe5ebbe95) the refused
	// registration is an ordinary user error: the value is returned to the
	// sender. On Lane S\'s head 1b013b57a2 alone it ended as ExecutionFailed
	// with vm.ErrDRWAExecution, no fee and nothing handed on (commit b580ab6b9f).
	"registration/refused (a frame of two certificates)": {code: vmcommon.UserError, fees: 59996773, handed: 1, handedValue: 1000, toSender: 1},
	// DEFECTS 24a corrected: a relayed original is refused as a request the
	// node does not admit — a failed transaction at its destination (user
	// error, no processor error), its value returned, the fee kept. Before the
	// correction it ended as ExecutionFailed with vm.ErrDRWAExecution.
	"registration/relayed": {code: vmcommon.UserError, fees: 59994560, handed: 1, handedValue: 1000, toSender: 1},
	// D1 A adds the material frame's 213 intrinsic gas units and forwards
	// three configured 79-unit prepaid activation-state legs on acceptance.
	// The legitimate scoped CEB now uses the original 7-byte programme ID
	// rather than the unrelated 11-byte placeholder: 8 less hex data bytes
	// at source, 8 more of the same original fee at destination.
	"activation/accepted": {code: vmcommon.Ok, fees: 59996011, devFees: 5999601, handed: 3, handedGas: 3 * 79},
	"activation/refused (two of three shards acknowledged)": {code: vmcommon.UserError, fees: 59996248},
	"activation/relayed":                       {code: vmcommon.UserError, fees: 59996247},
	"seal/accepted":                            {code: vmcommon.Ok, fees: 59999055, devFees: 5999905, handed: 3, handedGas: 3 * 79},
	"seal/refused (two of three shards ready)": {code: vmcommon.UserError, fees: 59999292},
	"seal/relayed":                             {code: vmcommon.UserError, fees: 59999291},
}

// lanetSourceFees is the fee the source shard accumulates for each
// operation's original (the move-balance part of the full fee).
var lanetSourceFees = map[string]uint64{"registration": 5439, "registration/refused": 3227, "activation": 3752, "seal": 708}

func lanetBig(t *testing.T, s string) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(s, 10)
	require.True(t, ok, s)
	return v
}

func lanetMetaPinned(t *testing.T, name string, o *lanetObservation) {
	t.Helper()
	pin, ok := lanetMetaPins[name]
	require.True(t, ok, name)
	require.Equal(t, pin.code.String(), o.Code)
	if pin.drwaErr {
		require.ErrorIs(t, o.err, vm.ErrDRWAExecution)
	} else {
		require.NoError(t, o.err)
	}
	require.Equal(t, fmt.Sprint(pin.fees), o.Fees, "fees accumulated at the metachain")
	require.Equal(t, fmt.Sprint(pin.devFees), o.DevFees, "developer share")
	require.Len(t, o.Handed, pin.handed)
	var gas uint64
	var value int64
	toSender := 0
	for _, h := range o.Handed {
		gas += h.GasLimit
		value += lanetBig(t, h.Value).Int64()
		if h.ToSender {
			toSender++
		}
	}
	require.Equal(t, pin.toSender, toSender, "results addressed back to the original's sender")
	require.Equal(t, pin.handedGas, gas)
	require.Equal(t, pin.handedValue, value)
	// The sender is in a shard: the metachain has no account of it to charge.
	require.Equal(t, "0", o.SenderBefore)
	require.Equal(t, o.SenderBefore, o.SenderAfter)
	require.Equal(t, [2]uint64{0, 0}, o.SenderNonce)
	if !pin.drwaErr {
		// What the metachain accumulates and what it forwards make up the
		// full fee less the source shard's part.
		operation := name[:bytes.IndexByte([]byte(name), '/')]
		source := lanetSourceFees[operation]
		if name == "registration/refused (a frame of two certificates)" {
			source = lanetSourceFees["registration/refused"]
		}
		if o.Relayed {
			// The relayed original's move-balance part is one gas unit more.
			source++
		}
		require.EqualValues(t, lanetFullFee, pin.fees+gas+source, "metachain fees + forwarded gas + source fee")
	}
}

func lanetSourcePinned(t *testing.T, name string, o *lanetObservation) {
	t.Helper()
	operation := name[:bytes.IndexByte([]byte(name), '/')]
	fee := lanetSourceFees[operation]
	if name == "registration/refused (a frame of two certificates)" {
		fee = lanetSourceFees["registration/refused"]
	}
	// The source shard processes every form alike: it cannot tell an
	// accepted call from one the metachain will refuse.
	require.Equal(t, vmcommon.Ok.String(), o.Code)
	require.NoError(t, o.err)
	if o.Relayed {
		// The relayed original's move-balance part is one gas unit more.
		fee++
	}
	require.Equal(t, fmt.Sprint(fee), o.Fees)
	require.Equal(t, [2]uint64{0, 1}, o.SenderNonce, "the sender's nonce is incremented")
	value := lanetBig(t, o.Value)
	before, after := lanetBig(t, o.SenderBefore), lanetBig(t, o.SenderAfter)
	if o.Relayed {
		// The relayer pays the full fee; its nonce is not touched; the
		// sender pays the value only.
		require.Zero(t, value.Cmp(new(big.Int).Sub(before, after)), "the sender pays the value only")
		relayerBefore, relayerAfter := lanetBig(t, o.RelayerBefore), lanetBig(t, o.RelayerAfter)
		require.Zero(t, big.NewInt(lanetFullFee).Cmp(new(big.Int).Sub(relayerBefore, relayerAfter)), "the relayer pays the full fee")
		require.Equal(t, [2]uint64{0, 0}, o.RelayerNonce)
	} else {
		require.Zero(t, new(big.Int).Add(value, big.NewInt(lanetFullFee)).Cmp(new(big.Int).Sub(before, after)),
			"the full fee and the value leave the sender")
	}
	require.Empty(t, o.Handed, "the source shard hands nothing on through its forwarder")
}

func lanetGuardianPinned(t *testing.T, name string, o *lanetObservation) {
	t.Helper()
	switch name {
	case "guarded with the active guardian":
		require.Equal(t, vmcommon.Ok.String(), o.Code)
		require.NoError(t, o.err)
		require.Equal(t, [2]uint64{0, 1}, o.SenderNonce)
		require.Zero(t, big.NewInt(lanetFullFee+1000).Cmp(new(big.Int).Sub(lanetBig(t, o.SenderBefore), lanetBig(t, o.SenderAfter))))
		// The guarded original's fee: the registration's plus the guarded
		// transaction's extra gas.
		require.Equal(t, "55439", o.Fees)
	default:
		require.Equal(t, vmcommon.UserError.String(), o.Code)
		require.ErrorIs(t, o.err, process.ErrTransactionNotExecutable)
		require.Equal(t, [2]uint64{0, 0}, o.SenderNonce, "no nonce taken")
		require.Equal(t, o.SenderBefore, o.SenderAfter, "no fee taken")
		require.Equal(t, "0", o.Fees)
	}
	if name == "unguarded original from a guarded account" {
		require.ErrorIs(t, o.err, process.ErrTransactionNotExecutable)
		require.Contains(t, o.Err, "not allowed to bypass guardian")
	}
	if name == "guarded with another guardian" {
		require.Contains(t, o.Err, "mismatch between transaction guardian and configured account guardian")
	}
}
