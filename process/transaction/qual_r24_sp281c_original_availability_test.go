package transaction

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	native "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	it "github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Detached availability observer: records the native handoff only, and
// always refuses. It has no receipt, policy or state-writing capability.
type r24OriginalUnavailable struct {
	*testscommon.SCProcessorMock
	t       *testing.T
	tx      *native.Transaction
	account state.UserAccountHandler
	hash    []byte
	calls   []uint64
	cause   error
}

func (o *r24OriginalUnavailable) ExecuteDRWANativeDestinationOriginal(tx *native.Transaction, destination state.UserAccountHandler, hash []byte) (vmcommon.ReturnCode, error) {
	require.Same(o.t, o.tx, tx)
	require.Same(o.t, o.account, destination)
	require.Equal(o.t, o.hash, hash)
	o.calls = append(o.calls, 0)
	return vmcommon.ExecutionFailed, o.cause
}
func (o *r24OriginalUnavailable) ExecuteDRWANativeDestinationOriginalWithReservation(tx *native.Transaction, destination state.UserAccountHandler, hash []byte, gas uint64) (vmcommon.ReturnCode, error) {
	require.Same(o.t, o.tx, tx)
	require.Same(o.t, o.account, destination)
	require.Equal(o.t, o.hash, hash)
	o.calls = append(o.calls, gas)
	return vmcommon.ExecutionFailed, o.cause
}
func (o *r24OriginalUnavailable) ExecuteDRWADirectHolderOriginal(*native.Transaction, state.UserAccountHandler, state.UserAccountHandler, *LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	o.t.Fatal("missing source authentication must not enter the original executor")
	return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
}

func (o *r24OriginalUnavailable) ExecuteDRWAHolderDecisionOriginal(*native.Transaction, state.UserAccountHandler, state.UserAccountHandler, *LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	o.t.Fatal("unavailable authentication must not reach the holder decision owner")
	return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
}

func TestQualR24SP281COriginalAvailabilityAcrossNativeShards(t *testing.T) {
	source, destination := bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{1}, 32)
	tx := &native.Transaction{SndAddr: source, RcvAddr: destination, Value: big.NewInt(0), GasPrice: 1, GasLimit: 100, Data: []byte("ordinaryRead")}
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	hash, err := core.CalculateHash(codec, hasher, tx)
	require.NoError(t, err)
	srcDB, dstDB := it.CreateInMemoryShardAccountsDB(), it.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, srcDB.Close()); require.NoError(t, dstDB.Close()) })
	fund := func(db state.AccountsAdapter, address []byte) (state.UserAccountHandler, []byte) {
		account, e := db.LoadAccount(address)
		require.NoError(t, e)
		user := account.(state.UserAccountHandler)
		require.NoError(t, user.AddToBalance(big.NewInt(40)))
		require.NoError(t, db.SaveAccount(user))
		root, e := db.Commit()
		require.NoError(t, e)
		return user, root
	}
	sender, srcRoot := fund(srcDB, source)
	recipient, dstRoot := fund(dstDB, destination)
	srcCoord, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	dstCoord, err := sharding.NewMultiShardCoordinator(2, 1)
	require.NoError(t, err)
	require.Equal(t, uint32(0), srcCoord.ComputeId(source))
	require.Equal(t, uint32(1), dstCoord.ComputeId(destination))
	src := &txProcessor{baseTxProcessor: &baseTxProcessor{accounts: srcDB, shardCoordinator: srcCoord, hasher: hasher, scProcessor: &testscommon.SCProcessorMock{}}}
	dst := &txProcessor{baseTxProcessor: &baseTxProcessor{accounts: dstDB, shardCoordinator: dstCoord, hasher: hasher, scProcessor: &testscommon.SCProcessorMock{}}}
	refuse := func(code vmcommon.ReturnCode, e error) {
		require.Equal(t, vmcommon.ExecutionFailed, code)
		require.ErrorIs(t, e, vm.ErrDRWAExecution)
	}
	refuse(src.processDRWAOriginal(nil, hash, process.BuiltInFunctionCall, false, sender, nil, nil))
	refuse(src.processDRWAOriginal(tx, hash, process.BuiltInFunctionCall, false, nil, nil, nil))
	refuse(src.processDRWAOriginal(tx, hash, process.BuiltInFunctionCall, false, sender, nil, nil))
	refuse(dst.processDRWAOriginal(tx, hash, process.BuiltInFunctionCall, false, nil, recipient, nil))
	refuse(dst.processDRWAOriginal(tx, hash, process.BuiltInFunctionCall, false, sender, recipient, nil))
	refuse(src.processDRWAHolderDecisionOriginal(tx, hash, process.BuiltInFunctionCall, false, sender, recipient))
	owner := &r24OriginalUnavailable{SCProcessorMock: &testscommon.SCProcessorMock{}, t: t, tx: tx, account: recipient, hash: hash, cause: errors.New("independent destination application unavailable")}
	src.scProcessor = owner
	code, e := src.processDRWAOriginal(tx, hash, process.BuiltInFunctionCall, false, sender, nil, nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, e, ErrLeaseOriginalSourceIncomplete)
	// An incomplete provider is neither an authenticated original nor an
	// entitlement. Invalid native identity is classified before any effect.
	src.drwaOriginalSource = &NativeValidationSource{}
	src.enableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	code, e = src.processDRWAOriginal(tx, nil, process.BuiltInFunctionCall, false, sender, nil, nil)
	require.Equal(t, vmcommon.UserError, code)
	require.ErrorIs(t, e, ErrLeaseOriginalNotAuthenticated)
	require.ErrorIs(t, e, process.ErrTransactionNotExecutable)
	local := *tx
	local.RcvAddr = source
	code, e = src.processDRWAHolderDecisionOriginal(&local, nil, process.BuiltInFunctionCall, false, sender, sender)
	require.Equal(t, vmcommon.UserError, code)
	require.ErrorIs(t, e, ErrLeaseOriginalNotAuthenticated)
	require.ErrorIs(t, e, process.ErrTransactionNotExecutable)
	auth, e := src.authenticateDRWANativeOriginal(tx, hash, process.BuiltInFunctionCall, false)
	require.Error(t, e)
	require.Nil(t, auth)
	dst.scProcessor = owner
	code, e = dst.processDRWAOriginal(tx, hash, process.BuiltInFunctionCall, false, nil, recipient, nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, e, owner.cause)
	// The reservation is a labelled observation only. The destination does
	// not execute even with a matching observation and never asserts authority.
	reservation := &nativeDestinationReservation{hash: hash, source: 0, destination: 1, gas: 20}
	code, e = dst.processDRWAOriginal(tx, hash, process.BuiltInFunctionCall, false, nil, recipient, reservation)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, e, owner.cause)
	require.Equal(t, []uint64{0, 20}, owner.calls)
	before := len(owner.calls)
	reservation.gas = 0
	refuse(dst.processDRWAOriginal(tx, hash, process.BuiltInFunctionCall, false, nil, recipient, reservation))
	require.Len(t, owner.calls, before)
	for _, v := range []struct {
		db      state.AccountsAdapter
		root    []byte
		address []byte
	}{{srcDB, srcRoot, source}, {dstDB, dstRoot, destination}} {
		actual, e := v.db.RootHash()
		require.NoError(t, e)
		require.Equal(t, v.root, actual)
		require.Zero(t, v.db.JournalLen())
		a, e := v.db.GetExistingAccount(v.address)
		require.NoError(t, e)
		u := a.(state.UserAccountHandler)
		require.Equal(t, big.NewInt(40), u.GetBalance())
		require.Zero(t, u.GetNonce())
	}
}
