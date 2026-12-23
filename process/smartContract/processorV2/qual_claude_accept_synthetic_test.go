package processorV2

// SYNTHETIC test fixtures (owner entry 264). Every collaborator that would
// supply protected authority, funding, source evidence or a DRWA effect is an
// in-test fake declared in this file. The native transaction processor, the
// V2 smart-contract processor, the trie-backed accounts adapter and the
// ed25519 signatures are the real components. Nothing here claims a
// qualification result, a live-network run or real DRWA authority.

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/hashing/keccak"
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	ed25519SingleSig "github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

const (
	claudeAcceptGasPrice = uint64(2)
	claudeAcceptGasLimit = uint64(50000)
	claudeAcceptMoveGas  = uint64(1000)
	claudeAcceptBalance  = int64(1000000)
)

// claudeAcceptEconomics adds the historical epoch fee owner to the existing
// economics mock. The fee formula is a labelled synthetic tariff.
type claudeAcceptEconomics struct {
	*economicsmocks.EconomicsHandlerMock
	epochFee func(data.TransactionWithFeeHandler, uint64, uint32) *big.Int
}

func (e *claudeAcceptEconomics) ComputeFeeForProcessingInEpoch(tx data.TransactionWithFeeHandler, gas uint64, epoch uint32) *big.Int {
	return e.epochFee(tx, gas, epoch)
}

// claudeAcceptHook is the existing blockchain hook stub plus the two DRWA
// counter readbacks. A nil counterErr is a synthetic "within bounds" answer.
type claudeAcceptHook struct {
	*testscommon.BlockChainHookStub
	counterErr error
	counters   int
}

func (h *claudeAcceptHook) CheckDRWADirectHolderBuiltinCounters(*vmcommon.ContractCallInput) error {
	h.counters++
	return h.counterErr
}

func (h *claudeAcceptHook) CheckDRWAInitialSupplyBuiltinCounters(*vmcommon.ContractCallInput) error {
	h.counters++
	return h.counterErr
}

// claudeAcceptOwner is the SYNTHETIC installed DRWA owner. It records the
// genuine native authentication object the real tx processor passes in and
// returns the synthetic outputs the test selects. It has no authority.
type claudeAcceptOwner struct {
	t                         *testing.T
	selectValue, selectHolder bool
	value                     func(*transaction.Transaction, *nativeTx.LeaseOriginalAuthentication, *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error)
	holder                    func(*transaction.Transaction, *nativeTx.LeaseOriginalAuthentication, *vmcommon.ContractCallInput, func(*vmcommon.VMOutput, func() error) error) (*vmcommon.VMOutput, error)
	auths                     []*nativeTx.LeaseOriginalAuthentication
	inputs                    []*vmcommon.ContractCallInput
}

func (o *claudeAcceptOwner) SelectOriginal(*transaction.Transaction) bool { return o.selectValue }
func (o *claudeAcceptOwner) CheckDestinationOriginal(*transaction.Transaction, []byte, *vmcommon.ContractCallInput) error {
	o.t.Fatal("synthetic local owner has no destination original")
	return vm.ErrDRWAExecution
}
func (o *claudeAcceptOwner) CheckIncomingValueSCR(*smartContractResult.SmartContractResult, []byte) (bool, error) {
	return false, nil
}
func (o *claudeAcceptOwner) ExecuteOriginal(tx *transaction.Transaction, auth *nativeTx.LeaseOriginalAuthentication, input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	o.auths = append(o.auths, auth)
	o.inputs = append(o.inputs, input)
	if o.value == nil {
		o.t.Fatal("synthetic owner: value execution not expected")
	}
	return o.value(tx, auth, input)
}
func (o *claudeAcceptOwner) SelectHolderDecisionOriginal(*transaction.Transaction) bool {
	return o.selectHolder
}
func (o *claudeAcceptOwner) ExecuteHolderDecisionOriginal(tx *transaction.Transaction, auth *nativeTx.LeaseOriginalAuthentication,
	input *vmcommon.ContractCallInput, finish func(*vmcommon.VMOutput, func() error) error) (*vmcommon.VMOutput, error) {
	o.auths = append(o.auths, auth)
	o.inputs = append(o.inputs, input)
	if o.holder == nil {
		o.t.Fatal("synthetic owner: holder execution not expected")
	}
	return o.holder(tx, auth, input, finish)
}
func (o *claudeAcceptOwner) IsInterfaceNil() bool { return o == nil }

type claudeAcceptWorld struct {
	t          *testing.T
	db         state.AccountsAdapter
	coord      sharding.Coordinator
	sc         *scProcessor
	txProc     process.TransactionProcessor
	owner      *claudeAcceptOwner
	hook       *claudeAcceptHook
	economics  *claudeAcceptEconomics
	source     nativeTx.NativeValidationSource
	key        crypto.PrivateKey
	sender     []byte
	recipient  []byte
	forwarded  []data.TransactionHandler
	fees       []*big.Int
	logs       int
	cached     *cache.CacherMock
	failedSave int
}

var (
	claudeAcceptKeyGen = signing.NewKeyGenerator(ed25519.NewEd25519())
	claudeAcceptSigner = &ed25519SingleSig.Ed25519Signer{}
)

// claudeAcceptNewWorld builds the real native tx processor and the real V2
// smart-contract processor over one in-memory trie. The economics, gas
// schedule and installed DRWA owner are synthetic.
func claudeAcceptNewWorld(t *testing.T) *claudeAcceptWorld {
	t.Helper()
	w := &claudeAcceptWorld{t: t, db: qualPartialsR01Accounts(t)}
	coord, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	w.coord = coord
	for {
		key, pub := claudeAcceptKeyGen.GeneratePair()
		address, e := pub.ToByteArray()
		require.NoError(t, e)
		if coord.ComputeId(address) == coord.SelfId() && !core.IsSmartContractAddress(address) {
			w.key, w.sender = key, address
			break
		}
	}
	w.recipient = bytes.Repeat([]byte{0x42}, 32)
	for coord.ComputeId(w.recipient) != coord.SelfId() {
		w.recipient[31]++
	}
	for _, address := range [][]byte{w.sender, w.recipient} {
		a, e := w.db.LoadAccount(address)
		require.NoError(t, e)
		if bytes.Equal(address, w.sender) {
			require.NoError(t, a.(state.UserAccountHandler).AddToBalance(big.NewInt(claudeAcceptBalance)))
		}
		require.NoError(t, w.db.SaveAccount(a))
	}
	_, err = w.db.Commit()
	require.NoError(t, err)

	w.economics = &claudeAcceptEconomics{EconomicsHandlerMock: &economicsmocks.EconomicsHandlerMock{
		ComputeGasLimitCalled: func(data.TransactionWithFeeHandler) uint64 { return claudeAcceptMoveGas },
		ComputeTxFeeCalled: func(tx data.TransactionWithFeeHandler) *big.Int {
			return core.SafeMul(tx.GetGasLimit(), tx.GetGasPrice())
		},
		ComputeFeeForProcessingCalled: func(tx data.TransactionWithFeeHandler, gas uint64) *big.Int {
			return core.SafeMul(tx.GetGasPrice(), gas)
		},
		ComputeMoveBalanceFeeCalled: func(tx data.TransactionWithFeeHandler) *big.Int {
			return core.SafeMul(tx.GetGasPrice(), claudeAcceptMoveGas)
		},
		MaxGasHigherFactorAcceptedCalled: func() uint64 { return 10 },
		DeveloperPercentageCalled:        func() float64 { return 0 },
	}, epochFee: func(tx data.TransactionWithFeeHandler, gas uint64, _ uint32) *big.Int {
		return core.SafeMul(tx.GetGasPrice(), gas)
	}}
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.PenalizedTooMuchGasFlag, common.SCDeployFlag)
	converter := testscommon.NewPubkeyConverterMock(32)
	parser := smartContract.NewArgumentParser()
	types := &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
		return process.BuiltInFunctionCall, process.BuiltInFunctionCall, false
	}}
	w.hook = &claudeAcceptHook{BlockChainHookStub: &testscommon.BlockChainHookStub{}}
	w.owner = &claudeAcceptOwner{t: t}
	w.cached = cache.NewCacherMock()
	args := createMockSmartContractProcessorArguments()
	args.AccountsDB, args.Marshalizer, args.Hasher, args.ShardCoordinator = w.db, codec, hasher, coord
	args.ArgsParser, args.EconomicsFee, args.TxTypeHandler, args.BlockChainHook = parser, w.economics, types, w.hook
	args.EnableEpochsHandler, args.PubkeyConv, args.VMOutputCacher = flags, converter, w.cached
	args.DRWADirectHolderOwner = w.owner
	args.ScrForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, _ []byte) error {
		w.forwarded = append(w.forwarded, txs...)
		return nil
	}}
	args.TxFeeHandler = &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(fee *big.Int, _ *big.Int, _ []byte) {
		w.fees = append(w.fees, new(big.Int).Set(fee))
	}}
	args.TxLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func([]byte, data.TransactionHandler, []*vmcommon.LogEntry) error {
		w.logs++
		return nil
	}}
	args.BadTxForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func([]data.TransactionHandler, []byte) error {
		w.failedSave++
		return nil
	}}
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	w.sc = sc

	versionChecker := versioning.NewTxVersionChecker(core.InitialVersionOfTransaction)
	signMarshaller := &marshal.JsonMarshalizer{}
	w.source = nativeTx.NativeValidationSource{ProtoMarshalizer: codec, SignMarshalizer: signMarshaller, Hasher: hasher,
		TxSignHasher: keccak.NewKeccak(), KeyGen: claudeAcceptKeyGen, Signer: claudeAcceptSigner, Converter: converter,
		VersionChecker: versionChecker, Coordinator: coord, FeeHandler: w.economics, VerifiedTransactions: &testscommon.WhiteListHandlerStub{},
		ArgsParser: parser, EnableEpochsHandler: flags, ChainID: "T"}
	source := w.source
	txProc, err := nativeTx.NewTxProcessor(nativeTx.ArgsNewTxProcessor{
		Accounts: w.db, Hasher: hasher, PubkeyConv: converter, Marshalizer: codec, SignMarshalizer: signMarshaller,
		ShardCoordinator: coord, ScProcessor: sc, TxFeeHandler: args.TxFeeHandler, TxTypeHandler: types, EconomicsFee: w.economics,
		ReceiptForwarder: &mock.IntermediateTransactionHandlerMock{}, BadTxForwarder: args.BadTxForwarder, ArgsParser: parser,
		ScrForwarder: args.ScrForwarder, EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{}, EnableEpochsHandler: flags,
		TxVersionChecker: versionChecker, GuardianChecker: &guardianMocks.GuardedAccountHandlerStub{},
		TxLogsProcessor: args.TxLogsProcessor, DRWAOriginalSource: &source,
	})
	require.NoError(t, err)
	w.txProc = txProc
	return w
}

// signed returns a genuinely signed synthetic ESDTTransfer original.
func (w *claudeAcceptWorld) signed(nonce uint64, value ...int64) *transaction.Transaction {
	w.t.Helper()
	amount := int64(0)
	if len(value) != 0 {
		amount = value[0]
	}
	tx := &transaction.Transaction{SndAddr: bytes.Clone(w.sender), RcvAddr: bytes.Clone(w.recipient), Value: big.NewInt(amount),
		Nonce: nonce, GasPrice: claudeAcceptGasPrice, GasLimit: claudeAcceptGasLimit,
		Data:    []byte(fmt.Sprintf("%s@%x@04", core.BuiltInFunctionESDTTransfer, []byte("SYNTH-abcdef"))),
		ChainID: []byte(w.source.ChainID), Version: core.InitialVersionOfTransaction}
	signing, err := tx.GetDataForSigning(w.source.Converter, w.source.SignMarshalizer, w.source.TxSignHasher)
	require.NoError(w.t, err)
	tx.Signature, err = w.source.Signer.Sign(w.key, signing)
	require.NoError(w.t, err)
	return tx
}

func (w *claudeAcceptWorld) account(address []byte) state.UserAccountHandler {
	w.t.Helper()
	a, err := w.db.GetExistingAccount(address)
	require.NoError(w.t, err)
	return a.(state.UserAccountHandler)
}

func (w *claudeAcceptWorld) hash(tx *transaction.Transaction) []byte {
	w.t.Helper()
	h, err := core.CalculateHash(w.sc.marshalizer, w.sc.hasher, tx)
	require.NoError(w.t, err)
	return h
}

// genuineAuth runs the real native tx processor on a signed original and
// returns the native source observation it handed the installed owner. The
// synthetic owner refuses (UserError public refusal), so the sender is charged
// the ordinary failure outcome; the returned auth is the real object.
func (w *claudeAcceptWorld) genuineAuth(tx *transaction.Transaction) *nativeTx.LeaseOriginalAuthentication {
	w.t.Helper()
	w.owner.selectValue = true
	w.owner.value = func(*transaction.Transaction, *nativeTx.LeaseOriginalAuthentication, *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
		return nil, fmt.Errorf("%w: synthetic refusal", vm.ErrDRWADirectHolderRefused)
	}
	before := len(w.owner.auths)
	code, err := w.txProc.ProcessTransaction(tx)
	require.NoError(w.t, err)
	require.Equal(w.t, vmcommon.UserError, code)
	require.Len(w.t, w.owner.auths, before+1)
	auth := w.owner.auths[before]
	require.NotNil(w.t, auth.NativeSourceAuthorization())
	require.True(w.t, auth.NativeSourceAuthorization().MatchesOriginal(tx, w.coord.SelfId()))
	w.owner.selectValue, w.owner.value = false, nil
	_, err = w.db.Commit()
	require.NoError(w.t, err)
	return auth
}

// okOutput is the synthetic owner's local result: no output account, all
// value effects already applied by the owner in the same journal.
func claudeAcceptOKOutput(input *vmcommon.ContractCallInput, used uint64) *vmcommon.VMOutput {
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: input.GasProvided - used}
}

// The real native tx processor authenticates the signed synthetic original,
// binds the native source observation, and reaches the installed V2 owner via
// ExecuteDRWADirectHolderOriginal. The synthetic owner returns a successful
// local output; the V2 processor charges, refunds, verifies the refund
// readback and publishes exactly one refund result and one fee.
func TestQualClaudeAcceptSyntheticLocalDRWAOriginalCompletes(t *testing.T) {
	w := claudeAcceptNewWorld(t)
	tx := w.signed(0)
	marker := []byte("synthetic-owner-effect")
	w.owner.selectValue = true
	w.owner.value = func(original *transaction.Transaction, auth *nativeTx.LeaseOriginalAuthentication, input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
		require.Equal(t, core.BuiltInFunctionESDTTransfer, input.Function)
		require.Equal(t, claudeAcceptGasLimit-claudeAcceptMoveGas, input.GasProvided)
		require.True(t, auth.NativeSourceAuthorization().MatchesOriginal(original, w.coord.SelfId()))
		// The synthetic owner's in-journal effect on the recipient.
		a, err := w.db.LoadAccount(w.recipient)
		require.NoError(t, err)
		require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue(marker, []byte{1}))
		require.NoError(t, w.db.SaveAccount(a))
		return claudeAcceptOKOutput(input, 6000), nil
	}
	code, err := w.txProc.ProcessTransaction(tx)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Len(t, w.owner.auths, 1)
	require.Equal(t, 1, w.hook.counters)

	provided := claudeAcceptGasLimit - claudeAcceptMoveGas
	remaining := provided - 6000
	refund := new(big.Int).SetUint64(remaining * claudeAcceptGasPrice)
	charged := new(big.Int).SetUint64(claudeAcceptGasLimit * claudeAcceptGasPrice)
	sender := w.account(w.sender)
	require.Equal(t, uint64(1), sender.GetNonce())
	want := new(big.Int).Sub(big.NewInt(claudeAcceptBalance), charged)
	want.Add(want, refund)
	require.Equal(t, want, sender.GetBalance())
	value, _, err := w.account(w.recipient).RetrieveValue(marker)
	require.NoError(t, err)
	require.Equal(t, []byte{1}, value)

	require.Len(t, w.forwarded, 1)
	result := w.forwarded[0].(*smartContractResult.SmartContractResult)
	require.Equal(t, refund, result.Value)
	require.Equal(t, w.sender, result.RcvAddr)
	require.Equal(t, w.recipient, result.SndAddr)
	require.Equal(t, w.hash(tx), result.OriginalTxHash)
	require.Len(t, w.fees, 1)
	require.Equal(t, new(big.Int).Sub(charged, refund), w.fees[0])
	require.Zero(t, w.failedSave)
}

// Each local DRWA branch of the V2 builtin path refuses a non-conforming
// synthetic owner output as a DRWA execution failure, never an ordinary
// success or ordinary failure processing. The payment journal is the native
// caller's; here we assert no result, fee or log is published.
func TestQualClaudeAcceptSyntheticLocalDRWAOriginalRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		value  int64
		output func(*claudeAcceptWorld, *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error)
		before func(*claudeAcceptWorld)
	}{
		{name: "original value not accounted by owner output", value: 5, output: func(_ *claudeAcceptWorld, in *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			return claudeAcceptOKOutput(in, 6000), nil
		}},
		{name: "refund account unavailable", output: func(w *claudeAcceptWorld, in *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			w.sc.accounts = &claudeAcceptNthLoadFault{AccountsAdapter: w.db, address: w.sender, failAt: 2}
			return claudeAcceptOKOutput(in, 6000), nil
		}},
		{name: "owner returns no output", output: func(*claudeAcceptWorld, *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			return nil, nil
		}},
		{name: "sender reload unavailable", output: func(w *claudeAcceptWorld, in *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			w.sc.accounts = &claudeAcceptReloadFault{AccountsAdapter: w.db, address: w.sender}
			return claudeAcceptOKOutput(in, 6000), nil
		}},
		{name: "output account present", output: func(w *claudeAcceptWorld, in *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			out := claudeAcceptOKOutput(in, 6000)
			out.OutputAccounts = map[string]*vmcommon.OutputAccount{string(w.recipient): {Address: w.recipient}}
			return out, nil
		}},
		{name: "gas consumed above provision", output: func(_ *claudeAcceptWorld, in *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: in.GasProvided + 1}, nil
		}},
		{name: "scr size invariant", output: func(_ *claudeAcceptWorld, in *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			out := claudeAcceptOKOutput(in, 6000)
			out.ReturnData = [][]byte{bytes.Repeat([]byte{1}, maxTotalSCRsSize)}
			return out, nil
		}},
		{name: "refund readback mismatch", before: func(w *claudeAcceptWorld) {
			calls := 0
			w.economics.ComputeFeeForProcessingCalled = func(tx data.TransactionWithFeeHandler, gas uint64) *big.Int {
				calls++
				fee := core.SafeMul(tx.GetGasPrice(), gas)
				if calls > 1 {
					fee.Add(fee, big.NewInt(1)) // synthetic disagreement between refund and readback
				}
				return fee
			}
		}, output: func(_ *claudeAcceptWorld, in *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			return claudeAcceptOKOutput(in, 6000), nil
		}},
		{name: "final publication refused", before: func(w *claudeAcceptWorld) {
			w.sc.scrForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func([]data.TransactionHandler, []byte) error {
				return errors.New("synthetic forwarder unavailable")
			}}
		}, output: func(_ *claudeAcceptWorld, in *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			return claudeAcceptOKOutput(in, 6000), nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := claudeAcceptNewWorld(t)
			tx := w.signed(0, tc.value)
			if tc.before != nil {
				tc.before(w)
			}
			w.owner.selectValue = true
			w.owner.value = func(_ *transaction.Transaction, _ *nativeTx.LeaseOriginalAuthentication, in *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
				return tc.output(w, in)
			}
			code, err := w.txProc.ProcessTransaction(tx)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Equal(t, vmcommon.ExecutionFailed, code)
			require.Len(t, w.owner.auths, 1)
			require.Empty(t, w.fees)
			require.Zero(t, w.logs)
			require.Zero(t, w.failedSave)
		})
	}
}

// claudeAcceptReloadFault fails only the post-execution reload of one
// address; it is a synthetic storage fault, not a protected record.
type claudeAcceptReloadFault struct {
	state.AccountsAdapter
	address []byte
}

func (f *claudeAcceptReloadFault) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	if bytes.Equal(address, f.address) {
		return nil, errors.New("synthetic account reload fault")
	}
	return f.AccountsAdapter.LoadAccount(address)
}

func (f *claudeAcceptReloadFault) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	if bytes.Equal(address, f.address) {
		return nil, errors.New("synthetic account reload fault")
	}
	return f.AccountsAdapter.GetExistingAccount(address)
}

// authFor runs the real native tx processor once on the signed original and
// keeps the genuine native source observation it bound. The native journal
// is then reverted, so the account state is the pre-transaction state.
func (w *claudeAcceptWorld) authFor(tx *transaction.Transaction) *nativeTx.LeaseOriginalAuthentication {
	w.t.Helper()
	journal := w.db.JournalLen()
	root, err := w.db.RootHash()
	require.NoError(w.t, err)
	w.owner.selectValue = true
	w.owner.value = func(*transaction.Transaction, *nativeTx.LeaseOriginalAuthentication, *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
		return nil, fmt.Errorf("%w: synthetic refusal", vm.ErrDRWADirectHolderRefused)
	}
	_, _ = w.txProc.ProcessTransaction(tx)
	require.NotEmpty(w.t, w.owner.auths)
	auth := w.owner.auths[len(w.owner.auths)-1]
	require.True(w.t, auth.NativeSourceAuthorization().MatchesOriginal(tx, w.coord.SelfId()))
	require.NoError(w.t, w.db.RevertToSnapshot(journal))
	after, err := w.db.RootHash()
	require.NoError(w.t, err)
	require.Equal(w.t, root, after)
	w.owner.selectValue, w.owner.value, w.owner.auths, w.owner.inputs = false, nil, nil, nil
	w.forwarded, w.fees, w.logs, w.failedSave = nil, nil, 0, 0
	return auth
}

func (w *claudeAcceptWorld) loaded(address []byte) state.UserAccountHandler {
	w.t.Helper()
	a, err := w.db.LoadAccount(address)
	require.NoError(w.t, err)
	return a.(state.UserAccountHandler)
}

// holderFinish is the synthetic holder-decision writer: it hands the native
// terminal continuation one local output and a completion callback.
func (w *claudeAcceptWorld) holderFinish(used uint64, completeErr error, completes *int) {
	w.owner.selectHolder = true
	w.owner.holder = func(_ *transaction.Transaction, _ *nativeTx.LeaseOriginalAuthentication, in *vmcommon.ContractCallInput,
		finish func(*vmcommon.VMOutput, func() error) error) (*vmcommon.VMOutput, error) {
		out := claudeAcceptOKOutput(in, used)
		if err := finish(out, func() error { *completes++; return completeErr }); err != nil {
			return nil, err
		}
		return out, nil
	}
}

// A synthetic holder-decision writer completes through the real native tx
// processor and the V2 holder terminal: one charge, one native refund, the
// private completion exactly once, one fee and one refund result.
func TestQualClaudeAcceptSyntheticHolderDecisionOriginalCompletes(t *testing.T) {
	w := claudeAcceptNewWorld(t)
	tx := w.signed(0)
	completes := 0
	w.holderFinish(6000, nil, &completes)
	code, err := w.txProc.ProcessTransaction(tx)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, 1, completes)
	require.Len(t, w.owner.auths, 1)
	require.False(t, w.owner.auths[0].Guarded())
	require.False(t, w.owner.auths[0].Relayed())

	charged := new(big.Int).SetUint64(claudeAcceptGasLimit * claudeAcceptGasPrice)
	refund := new(big.Int).SetUint64((claudeAcceptGasLimit - claudeAcceptMoveGas - 6000) * claudeAcceptGasPrice)
	sender := w.account(w.sender)
	require.Equal(t, uint64(1), sender.GetNonce())
	want := new(big.Int).Sub(big.NewInt(claudeAcceptBalance), charged)
	require.Equal(t, want.Add(want, refund), sender.GetBalance())
	require.Len(t, w.forwarded, 1)
	require.Equal(t, refund, w.forwarded[0].GetValue())
	require.Equal(t, w.sender, w.forwarded[0].GetRcvAddr())
	require.Equal(t, []*big.Int{new(big.Int).Sub(charged, refund)}, w.fees)
	require.Equal(t, 1, w.logs)
	cached, ok := w.cached.Get(w.hash(tx))
	require.True(t, ok)
	require.Equal(t, vmcommon.Ok, cached.(*vmcommon.VMOutput).ReturnCode)
}

// Each check of the holder terminal continuation refuses a non-conforming
// synthetic writer output or a synthetic native-collaborator disagreement.
// None of them completes the private association or publishes a fee.
func TestQualClaudeAcceptSyntheticHolderDecisionTerminalRefusals(t *testing.T) {
	for _, tc := range []struct {
		name          string
		setup         func(*claudeAcceptWorld)
		completed     int
		err           error
		deterministic bool
	}{
		{name: "refund account unavailable", setup: func(w *claudeAcceptWorld) {
			inner := w.owner.holder
			w.owner.holder = func(tx *transaction.Transaction, a *nativeTx.LeaseOriginalAuthentication, in *vmcommon.ContractCallInput, f func(*vmcommon.VMOutput, func() error) error) (*vmcommon.VMOutput, error) {
				w.sc.accounts = &claudeAcceptNthLoadFault{AccountsAdapter: w.db, address: w.sender, failAt: 2}
				return inner(tx, a, in, f)
			}
		}},
		{name: "scr size invariant", setup: func(w *claudeAcceptWorld) {
			w.owner.holder = func(tx *transaction.Transaction, a *nativeTx.LeaseOriginalAuthentication, in *vmcommon.ContractCallInput, f func(*vmcommon.VMOutput, func() error) error) (*vmcommon.VMOutput, error) {
				out := claudeAcceptOKOutput(in, 6000)
				out.ReturnData = [][]byte{bytes.Repeat([]byte{1}, maxTotalSCRsSize)}
				if err := f(out, func() error { return nil }); err != nil {
					return nil, err
				}
				return out, nil
			}
		}, err: process.ErrResultingSCRIsTooBig, deterministic: true},
		{name: "refund readback disagrees", setup: func(w *claudeAcceptWorld) {
			calls := 0
			w.economics.ComputeFeeForProcessingCalled = func(tx data.TransactionWithFeeHandler, gas uint64) *big.Int {
				calls++
				fee := core.SafeMul(tx.GetGasPrice(), gas)
				if calls > 1 {
					fee.Add(fee, big.NewInt(1))
				}
				return fee
			}
		}},
		{name: "consumed fee disagrees with charge", setup: func(w *claudeAcceptWorld) {
			w.economics.ComputeMoveBalanceFeeCalled = func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(1) }
		}},
		{name: "private completion fails", setup: func(w *claudeAcceptWorld) {
			w.holderFinish(6000, vm.DRWAConfigFault("test private writer unavailable", errors.New("synthetic completion failure")), new(int))
		}, completed: -1},
		{name: "native publication fails", setup: func(w *claudeAcceptWorld) {
			w.sc.scrForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func([]data.TransactionHandler, []byte) error {
				return vm.DRWAConfigFault("test native forwarder unavailable", errors.New("synthetic forwarder unavailable"))
			}}
		}, completed: 1},
		{name: "continuation invoked twice", setup: func(w *claudeAcceptWorld) {
			w.owner.holder = func(_ *transaction.Transaction, _ *nativeTx.LeaseOriginalAuthentication, in *vmcommon.ContractCallInput, f func(*vmcommon.VMOutput, func() error) error) (*vmcommon.VMOutput, error) {
				out := claudeAcceptOKOutput(in, 6000)
				require.NoError(t, f(out, func() error { return nil }))
				require.ErrorIs(t, f(out, func() error { return nil }), vm.ErrDRWAExecution)
				require.ErrorIs(t, f(out, nil), vm.ErrDRWAExecution)
				return claudeAcceptOKOutput(in, 6000), nil // not the published output
			}
		}, completed: -2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := claudeAcceptNewWorld(t)
			tx := w.signed(0)
			completes := 0
			w.holderFinish(6000, nil, &completes)
			tc.setup(w)
			code, err := w.txProc.ProcessTransaction(tx)
			require.Equal(t, vmcommon.ExecutionFailed, code)
			if tc.deterministic {
				require.NotErrorIs(t, err, vm.ErrDRWAExecution)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
			} else {
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			}
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
			}
			switch tc.completed {
			case -2:
				require.Len(t, w.forwarded, 1) // the first, accepted publication
			case 1:
				require.Equal(t, 1, completes)
				require.Empty(t, w.forwarded)
			default:
				require.Zero(t, completes)
				require.Empty(t, w.forwarded)
				require.Empty(t, w.fees)
			}
		})
	}
}

// claudeAcceptNthLoadFault fails the failAt-th load of one address after it
// is installed: a synthetic storage fault, not a protected record.
type claudeAcceptNthLoadFault struct {
	state.AccountsAdapter
	address []byte
	failAt  int
	loads   int
}

func (f *claudeAcceptNthLoadFault) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	if bytes.Equal(address, f.address) {
		f.loads++
		if f.loads == f.failAt {
			return nil, errors.New("synthetic account load fault")
		}
	}
	return f.AccountsAdapter.LoadAccount(address)
}

// The holder entry's own native preconditions, each driven with the genuine
// native source observation and the real V2 processor. Every refusal leaves
// the sender balance and nonce of the committed state unchanged.
func TestQualClaudeAcceptSyntheticHolderDecisionEntryRefusals(t *testing.T) {
	writerRefusal := errors.New("synthetic writer refusal")
	for _, tc := range []struct {
		name  string
		setup func(*claudeAcceptWorld, state.UserAccountHandler)
	}{
		{name: "sender nonce differs from original", setup: func(_ *claudeAcceptWorld, sender state.UserAccountHandler) {
			sender.IncreaseNonce(1)
		}},
		{name: "fee exceeds sender balance", setup: func(w *claudeAcceptWorld, _ state.UserAccountHandler) {
			w.economics.ComputeTxFeeCalled = func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(claudeAcceptBalance + 1) }
		}},
		{name: "native payment refused", setup: func(w *claudeAcceptWorld, _ state.UserAccountHandler) {
			w.economics.CheckValidityTxValuesCalled = func(data.TransactionWithFeeHandler) error { return errors.New("synthetic validity refusal") }
		}},
		{name: "move gas disagrees with input provision", setup: func(w *claudeAcceptWorld, _ state.UserAccountHandler) {
			calls := 0
			w.economics.ComputeGasLimitCalled = func(data.TransactionWithFeeHandler) uint64 {
				calls++
				return claudeAcceptMoveGas + uint64(calls) - 1
			}
		}},
		{name: "post-payment readback disagrees", setup: func(w *claudeAcceptWorld, _ state.UserAccountHandler) {
			calls := 0
			w.economics.ComputeTxFeeCalled = func(tx data.TransactionWithFeeHandler) *big.Int {
				calls++
				fee := core.SafeMul(tx.GetGasLimit(), tx.GetGasPrice())
				if calls > 1 {
					fee.Add(fee, big.NewInt(1))
				}
				return fee
			}
		}},
		{name: "writer refuses", setup: func(w *claudeAcceptWorld, _ state.UserAccountHandler) {
			w.owner.holder = func(*transaction.Transaction, *nativeTx.LeaseOriginalAuthentication, *vmcommon.ContractCallInput, func(*vmcommon.VMOutput, func() error) error) (*vmcommon.VMOutput, error) {
				return nil, vm.DRWALocalRecordFault("test writer unavailable", writerRefusal)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := claudeAcceptNewWorld(t)
			tx := w.signed(0)
			auth := w.authFor(tx)
			root, err := w.db.RootHash()
			require.NoError(t, err)
			completes := 0
			w.holderFinish(6000, nil, &completes)
			sender, destination := w.loaded(w.sender), w.loaded(w.recipient)
			tc.setup(w, sender)
			code, err := w.sc.ExecuteDRWAHolderDecisionOriginal(tx, sender, destination, auth)
			require.Equal(t, vmcommon.ExecutionFailed, code)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			if tc.name == "writer refuses" {
				require.ErrorIs(t, err, writerRefusal)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			}
			require.Zero(t, completes)
			require.Empty(t, w.forwarded)
			require.Empty(t, w.fees)
			// The native caller owns the journal; revert as it does.
			require.NoError(t, w.db.RevertToSnapshot(0))
			after, err := w.db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			committed := w.account(w.sender)
			require.Zero(t, committed.GetNonce())
			require.Equal(t, big.NewInt(claudeAcceptBalance), committed.GetBalance())
		})
	}
}

func TestY04HolderProcessorRetainsDeterministicOwnerCause(t *testing.T) {
	w := claudeAcceptNewWorld(t)
	tx := w.signed(0)
	auth := w.authFor(tx)
	completes := 0
	w.holderFinish(6000, nil, &completes)
	cause := errors.New("test deterministic holder owner refusal")
	w.owner.holder = func(*transaction.Transaction, *nativeTx.LeaseOriginalAuthentication, *vmcommon.ContractCallInput, func(*vmcommon.VMOutput, func() error) error) (*vmcommon.VMOutput, error) {
		return nil, cause
	}
	sender, destination := w.loaded(w.sender), w.loaded(w.recipient)
	code, err := w.sc.ExecuteDRWAHolderDecisionOriginal(tx, sender, destination, auth)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.False(t, errors.Is(err, vm.ErrDRWAExecution))
	require.Zero(t, completes)
	require.Empty(t, w.forwarded)
	require.Empty(t, w.fees)
}

// claudeAcceptSettlement is the SYNTHETIC destination application owner. It
// builds the native baseline, attaches the reserved terminal Data and calls
// the publisher with the destination gas the test selects.
type claudeAcceptSettlement struct {
	t           *testing.T
	used        uint64
	destination uint64
	epoch       uint32
	data        []byte
	mutate      func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult)
	other       bool
	published   error
}

func (s *claudeAcceptSettlement) ExecuteDestinationSettlement(tx *transaction.Transaction, _ []byte, _ *vmcommon.ContractCallInput, _ uint64,
	build func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
	publish func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) (*vmcommon.VMOutput, error) {
	out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: s.destination - s.used}
	result, err := build(out, s.destination)
	if err != nil {
		return nil, err
	}
	result.Data = bytes.Clone(s.data)
	if s.mutate != nil {
		s.mutate(out, result)
	}
	s.published = publish(out, result, s.destination, s.epoch)
	if s.published != nil {
		return nil, s.published
	}
	if s.other {
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
	}
	return out, nil
}

func claudeAcceptDestinationWorld(t *testing.T) (*claudeAcceptWorld, *transaction.Transaction, []byte, uint64) {
	t.Helper()
	w := claudeAcceptNewWorld(t)
	remote := bytes.Repeat([]byte{0x61}, 32)
	for w.coord.ComputeId(remote) == w.coord.SelfId() {
		remote[31]++
	}
	tx := &transaction.Transaction{SndAddr: remote, RcvAddr: bytes.Clone(w.recipient), Value: big.NewInt(0), Nonce: 7,
		GasPrice: claudeAcceptGasPrice, GasLimit: claudeAcceptGasLimit, Data: []byte("ESDTTransfer@01@02")}
	gas := &testscommon.GasHandlerStub{
		ComputeGasProvidedByTxCalled: func(uint32, uint32, data.TransactionHandler) (uint64, uint64, error) {
			return 0, 9000, nil
		},
		GasRefundedCalled:  func([]byte) uint64 { return 0 },
		GasPenalizedCalled: func([]byte) uint64 { return 0 },
	}
	w.sc.gasHandler = gas
	return w, tx, w.hash(tx), 9000
}

// The real V2 destination publisher accepts one synthetic settlement whose
// destination work is within the native reservation: exactly the terminal
// result is forwarded, the fee is the historical-epoch processing fee of the
// work done, the output is cached, and no account changes.
func TestQualClaudeAcceptSyntheticDestinationSettlementPublishes(t *testing.T) {
	w, tx, hash, reserved := claudeAcceptDestinationWorld(t)
	var epochs []uint32
	w.economics.epochFee = func(tx data.TransactionWithFeeHandler, gas uint64, epoch uint32) *big.Int {
		epochs = append(epochs, epoch)
		return core.SafeMul(tx.GetGasPrice(), gas)
	}
	root, err := w.db.RootHash()
	require.NoError(t, err)
	owner := &claudeAcceptSettlement{t: t, used: 4000, destination: 4000, epoch: 3, data: []byte("DRWASettlementReceipt@01")}
	input := &vmcommon.ContractCallInput{}
	code, err := w.sc.executeNativeDestinationSettlement(owner, tx, hash, input, reserved)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, []uint32{3}, epochs)
	require.Len(t, w.forwarded, 1)
	forwarded := w.forwarded[0].(*smartContractResult.SmartContractResult)
	require.Equal(t, []byte("DRWASettlementReceipt@01"), forwarded.Data)
	require.Equal(t, w.recipient, forwarded.SndAddr)
	require.Equal(t, tx.SndAddr, forwarded.RcvAddr)
	require.Equal(t, hash, forwarded.OriginalTxHash)
	require.Equal(t, uint64(4000), forwarded.GasLimit)
	require.Zero(t, forwarded.Value.Sign())
	require.Equal(t, []*big.Int{big.NewInt(4000 * int64(claudeAcceptGasPrice))}, w.fees)
	require.Equal(t, 1, w.logs)
	cached, ok := w.cached.Get(hash)
	require.True(t, ok)
	require.Zero(t, cached.(*vmcommon.VMOutput).GasRemaining)
	after, err := w.db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, w.db.JournalLen())
}

// Each publication guard refuses a synthetic settlement before or at the
// native forwarder; a refusal publishes no fee and leaves the accounts as
// they were.
func TestQualClaudeAcceptSyntheticDestinationSettlementRefusals(t *testing.T) {
	sentinel := errors.New("synthetic native publisher unavailable")
	for _, tc := range []struct {
		name          string
		owner         func(*claudeAcceptSettlement)
		setup         func(*claudeAcceptWorld)
		forwarded     int
		err           error
		deterministic bool
	}{
		{name: "destination work above reservation", owner: func(s *claudeAcceptSettlement) { s.destination, s.used = 9001, 9001 }},
		{name: "partially unused destination gas", owner: func(s *claudeAcceptSettlement) { s.used = 2500 }},
		{name: "output account added after build", owner: func(s *claudeAcceptSettlement) {
			s.mutate = func(out *vmcommon.VMOutput, _ *smartContractResult.SmartContractResult) {
				out.OutputAccounts = map[string]*vmcommon.OutputAccount{"x": {Address: []byte("x")}}
			}
		}},
		{name: "economics has no epoch fee owner", setup: func(w *claudeAcceptWorld) { w.sc.economicsFee = w.economics.EconomicsHandlerMock }},
		{name: "epoch fee unavailable", setup: func(w *claudeAcceptWorld) {
			w.economics.epochFee = func(data.TransactionWithFeeHandler, uint64, uint32) *big.Int { return nil }
		}},
		{name: "negative epoch fee", setup: func(w *claudeAcceptWorld) {
			w.economics.epochFee = func(data.TransactionWithFeeHandler, uint64, uint32) *big.Int { return big.NewInt(-1) }
		}},
		{name: "publication encoder fails", setup: func(w *claudeAcceptWorld) {
			codec := w.sc.marshalizer
			calls := 0
			w.sc.marshalizer = &claudeAcceptCodec{Marshalizer: codec, marshal: func(v interface{}) ([]byte, error) {
				calls++
				if calls == 4 { // original hash, baseline, readback comparison, then publication copy
					return nil, sentinel
				}
				return codec.Marshal(v)
			}}
		}, err: sentinel, deterministic: true},
		{name: "publication decoder fails", setup: func(w *claudeAcceptWorld) {
			codec := w.sc.marshalizer
			calls := 0
			w.sc.marshalizer = &claudeAcceptCodec{Marshalizer: codec, unmarshal: func(v interface{}, raw []byte) error {
				calls++
				if calls == 2 { // baseline readback, then publication copy
					return sentinel
				}
				return codec.Unmarshal(v, raw)
			}}
		}, err: sentinel, deterministic: true},
		{name: "forwarder refuses", setup: func(w *claudeAcceptWorld) {
			w.sc.scrForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func([]data.TransactionHandler, []byte) error {
				return vm.DRWAConfigFault("test native forwarder unavailable", sentinel)
			}}
		}, err: sentinel},
		{name: "owner reports an unpublished output", owner: func(s *claudeAcceptSettlement) { s.other = true }, forwarded: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, tx, hash, reserved := claudeAcceptDestinationWorld(t)
			owner := &claudeAcceptSettlement{t: t, used: 4000, destination: 4000, epoch: 3, data: []byte("DRWASettlementReceipt@01")}
			if tc.owner != nil {
				tc.owner(owner)
			}
			if tc.setup != nil {
				tc.setup(w)
			}
			root, err := w.db.RootHash()
			require.NoError(t, err)
			code, err := w.sc.executeNativeDestinationSettlement(owner, tx, hash, &vmcommon.ContractCallInput{}, reserved)
			require.Equal(t, vmcommon.ExecutionFailed, code)
			if tc.deterministic {
				require.NotErrorIs(t, err, vm.ErrDRWAExecution)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
			} else {
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			}
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
			}
			require.Len(t, w.forwarded, tc.forwarded)
			if tc.forwarded == 0 {
				require.Empty(t, w.fees)
				require.Zero(t, w.logs)
				_, ok := w.cached.Get(hash)
				require.False(t, ok)
			}
			after, err := w.db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
		})
	}
}

// claudeAcceptCodec is a synthetic codec fault injector around the real
// gogo-proto marshaller.
type claudeAcceptCodec struct {
	marshal.Marshalizer
	marshal   func(interface{}) ([]byte, error)
	unmarshal func(interface{}, []byte) error
}

func (c *claudeAcceptCodec) Marshal(v interface{}) ([]byte, error) {
	if c.marshal != nil {
		return c.marshal(v)
	}
	return c.Marshalizer.Marshal(v)
}

func (c *claudeAcceptCodec) Unmarshal(v interface{}, raw []byte) error {
	if c.unmarshal != nil {
		return c.unmarshal(v, raw)
	}
	return c.Marshalizer.Unmarshal(v, raw)
}
