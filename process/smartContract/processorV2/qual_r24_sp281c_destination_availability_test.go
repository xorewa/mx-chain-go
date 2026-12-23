package processorV2

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A classification/availability supplier, not a positive application owner.
// It never supplies source authorization, a terminal receipt or a publication.
type r24UnavailableDestination struct {
	t     *testing.T
	check func(*transaction.Transaction, []byte, *vmcommon.ContractCallInput) error
}

func (d *r24UnavailableDestination) SelectOriginal(*transaction.Transaction) bool { return false }
func (d *r24UnavailableDestination) CheckDestinationOriginal(tx *transaction.Transaction, hash []byte, input *vmcommon.ContractCallInput) error {
	return d.check(tx, hash, input)
}
func (d *r24UnavailableDestination) CheckIncomingValueSCR(*smartContractResult.SmartContractResult, []byte) (bool, error) {
	d.t.Fatal("no incoming result on an unavailable original")
	return false, vm.ErrDRWAExecution
}
func (d *r24UnavailableDestination) ExecuteOriginal(*transaction.Transaction, *nativeTx.LeaseOriginalAuthentication, *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	d.t.Fatal("unavailable source must not enter native execution")
	return nil, vm.ErrDRWAExecution
}
func (d *r24UnavailableDestination) IsInterfaceNil() bool { return d == nil }

func TestQualR24SP281CCrossShardUnavailableDestination(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	sc.argsParser = smartContract.NewArgumentParser()
	db := qualPartialsR01Accounts(t)
	sc.accounts = db
	remote, local := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	a, err := db.LoadAccount(local)
	require.NoError(t, err)
	user := a.(state.UserAccountHandler)
	require.NoError(t, user.AddToBalance(big.NewInt(33)))
	require.NoError(t, db.SaveAccount(user))
	root, err := db.Commit()
	require.NoError(t, err)
	tx := &transaction.Transaction{SndAddr: remote, RcvAddr: local, Value: big.NewInt(0), GasLimit: 100, GasPrice: 2, Data: []byte("ordinaryRead")}
	hash, err := core.CalculateHash(sc.marshalizer, sc.hasher, tx)
	require.NoError(t, err)
	require.False(t, sc.SelectDRWADirectHolderOriginal(tx))
	unavailable := errors.New("independent destination evidence unavailable")
	var calls int
	var refusal error = unavailable
	sc.drwaDirectHolderOwner = &r24UnavailableDestination{t: t, check: func(actual *transaction.Transaction, h []byte, input *vmcommon.ContractCallInput) error {
		calls++
		require.Same(t, tx, actual)
		require.Equal(t, hash, h)
		require.Equal(t, local, input.RecipientAddr)
		require.Equal(t, remote, input.CallerAddr)
		require.Equal(t, "ordinaryRead", input.Function)
		return refusal
	}}
	require.False(t, sc.SelectDRWADirectHolderOriginal(tx))
	code, err := sc.ExecuteDRWANativeDestinationOriginal(tx, user, hash)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, unavailable)
	// Availability alone is not a terminal settlement.
	refusal = nil
	code, err = sc.ExecuteDRWANativeDestinationOriginal(tx, user, hash)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, 2, calls)
	code, err = sc.ExecuteDRWADirectHolderOriginal(tx, user, user, nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	code, err = sc.ExecuteDRWANativeDestinationOriginal(tx, nil, hash)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, 2, calls)
	malformed := *tx
	malformed.Data = []byte("ordinaryRead@zz")
	code, err = sc.ExecuteDRWANativeDestinationOriginal(&malformed, user, hash)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, 2, calls)

	// The real native gas owner supplies a reservation, but that observation
	// cannot replace an absent independent destination application context.
	types := &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
		return process.BuiltInFunctionCall, process.BuiltInFunctionCall, false
	}}
	gas, err := preprocess.NewGasComputation(sc.economicsFee, types, enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SCDeployFlag))
	require.NoError(t, err)
	sc.gasHandler = gas
	_, reserved, err := gas.ComputeGasProvidedByTx(sc.shardCoordinator.ComputeId(remote), sc.shardCoordinator.SelfId(), tx)
	require.NoError(t, err)
	require.Positive(t, reserved)
	sc.drwaDirectHolderOwner = &r24UnavailableDestinationWithSettlement{
		r24UnavailableDestination: sc.drwaDirectHolderOwner.(*r24UnavailableDestination),
		r24UnavailableSettlement:  r24UnavailableSettlement{refusal: unavailable},
	}
	code, err = sc.ExecuteDRWANativeDestinationOriginalWithReservation(tx, user, hash, reserved)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, unavailable)
	require.Equal(t, 2, calls)
	require.Zero(t, gas.TotalGasRefunded())
	require.Zero(t, gas.TotalGasPenalized())

	after, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, db.JournalLen())
	require.Equal(t, big.NewInt(33), user.GetBalance())
	require.Zero(t, user.GetNonce())
}

func TestQualR24SP281CNativeSettlementReadbackRefusals(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	db := qualPartialsR01Accounts(t)
	sc.accounts = db
	remote, local := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	tx := &transaction.Transaction{SndAddr: remote, RcvAddr: local, Value: big.NewInt(0), GasLimit: 100, GasPrice: 2, Nonce: 7}
	hash, err := core.CalculateHash(sc.marshalizer, sc.hasher, tx)
	require.NoError(t, err)
	out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 20}
	root, err := db.RootHash()
	require.NoError(t, err)
	// Detached constructors do not publish a result, even with valid ordinary
	// hash/shape; missing identity and incomplete input are refused.
	otherHash := bytes.Clone(hash)
	otherHash[0] ^= 1
	for _, h := range [][]byte{nil, otherHash} {
		baseline, e := sc.nativeDestinationSettlementBaseline(tx, h, out, 11)
		require.ErrorIs(t, e, vm.ErrDRWAExecution)
		require.Nil(t, baseline)
	}
	require.ErrorIs(t, sc.publishNativeDestinationSettlement(tx, hash, out, []byte{0xff}, nil, 11, 0), vm.ErrDRWAExecution)
	require.ErrorIs(t, sc.verifyLocalDRWAOriginalCompletion(tx, hash, out, nil, big.NewInt(0), nil), vm.ErrDRWAExecution)
	resolved, e := sc.resolveDRWADirectHolderOriginal(tx, nil, nil)
	require.ErrorIs(t, e, vm.ErrDRWAExecution)
	require.Nil(t, resolved)

	// An ordinary native refund readback cannot confirm a missing payer account.
	ordinary := &transaction.Transaction{SndAddr: local, RcvAddr: bytes.Repeat([]byte{4}, 32), Value: big.NewInt(0), GasLimit: 100, GasPrice: 2, Nonce: 1}
	h, e := core.CalculateHash(sc.marshalizer, sc.hasher, ordinary)
	require.NoError(t, e)
	refund := &smartContractResult.SmartContractResult{
		SndAddr: ordinary.RcvAddr, RcvAddr: ordinary.SndAddr, OriginalTxHash: h, PrevTxHash: h,
		Value: big.NewInt(40), GasPrice: ordinary.GasPrice, Nonce: ordinary.Nonce + 1, CallType: vmData.DirectCall,
	}
	require.ErrorIs(t, sc.verifyNativeLocalRefund(ordinary, h, out, []data.TransactionHandler{refund}, big.NewInt(0)), vm.ErrDRWAExecution)
	after, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, db.JournalLen())
}

// A destination supplier that has not obtained its native application facts.
// No construction or publication callback may be invoked by this supplier.
type r24UnavailableSettlement struct {
	refusal error
}

func (o r24UnavailableSettlement) ExecuteDestinationSettlement(_ *transaction.Transaction, _ []byte, _ *vmcommon.ContractCallInput, _ uint64,
	_ func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
	_ func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) (*vmcommon.VMOutput, error) {
	return nil, o.refusal
}

type r24UnavailableDestinationWithSettlement struct {
	*r24UnavailableDestination
	r24UnavailableSettlement
}

func TestQualR24SP281CSettlementUnavailableCannotReportSuccess(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	db := qualPartialsR01Accounts(t)
	sc.accounts = db
	root, err := db.RootHash()
	require.NoError(t, err)
	tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32), Value: big.NewInt(0), GasLimit: 100}
	hash, err := core.CalculateHash(sc.marshalizer, sc.hasher, tx)
	require.NoError(t, err)
	cause := errors.New("native recipient context absent")
	unavailable := vm.DRWALocalRecordFault("native recipient context absent", cause)
	code, err := sc.executeNativeDestinationSettlement(r24UnavailableSettlement{refusal: unavailable}, tx, hash, nil, 20)
	require.ErrorIs(t, err, cause)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Equal(t, vmcommon.ExecutionFailed, code)
	code, err = sc.executeNativeDestinationSettlement(r24UnavailableSettlement{}, tx, hash, nil, 20)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	after, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, db.JournalLen())
}
