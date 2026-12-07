package transaction

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// No native source is installed, and no transaction or authorization is
// provided. This checks only interface availability (SP2-22/23, SP2-43/44).
func TestQualFresh19OriginalSourceUnavailable(t *testing.T) {
	p := &txProcessor{}
	auth, err := p.authenticateDRWANativeOriginal(nil, nil, process.MoveBalance, false)
	require.Nil(t, auth)
	require.ErrorIs(t, err, ErrLeaseOriginalSourceIncomplete)
	code, err := p.processDRWAHolderDecisionOriginal(nil, nil, process.MoveBalance, false, nil, nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	code, err = p.processDRWAOriginal(nil, nil, process.MoveBalance, false, nil, nil, nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
}

type fresh19OrdinaryAccountView struct {
	state.UserAccountHandler
	address []byte
}

func (a *fresh19OrdinaryAccountView) AddressBytes() []byte { return a.address }
func (a *fresh19OrdinaryAccountView) IsInterfaceNil() bool { return a == nil }

// TEST ONLY ordinary account coordinates, no installed SP2-43/44 terminal
// owner. No transaction processing, signature verification, debit or actual
// holder decision is performed. Unavailable owner must not become a success.
func TestQualFresh19OriginalOwnerInterfacesUnavailable(t *testing.T) {
	coord, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	p := &txProcessor{baseTxProcessor: &baseTxProcessor{shardCoordinator: coord}}
	local := bytes.Repeat([]byte{4}, 32)
	second := bytes.Repeat([]byte{8}, 32)
	remote := bytes.Repeat([]byte{5}, 32)
	require.Equal(t, coord.SelfId(), coord.ComputeId(local))
	require.Equal(t, coord.SelfId(), coord.ComputeId(second))
	require.NotEqual(t, coord.SelfId(), coord.ComputeId(remote))
	sender := &fresh19OrdinaryAccountView{address: local}
	destination := &fresh19OrdinaryAccountView{address: second}
	ordinary := &nativeTx.Transaction{SndAddr: local, RcvAddr: second, Value: big.NewInt(0)}
	// Missing local account is an unavailable internal read, not a
	// transaction-data classification. It cannot be passed to an owner.
	code, err := p.processDRWAOriginal(ordinary, nil, process.MoveBalance, false, nil, destination, nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	code, err = p.processDRWAHolderDecisionOriginal(ordinary, nil, process.MoveBalance, false, sender, destination)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	code, err = p.processDRWAOriginal(ordinary, nil, process.MoveBalance, false, sender, destination, nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)

	incoming := &nativeTx.Transaction{SndAddr: remote, RcvAddr: second, Value: big.NewInt(0)}
	code, err = p.processDRWADestinationOriginal(incoming, nil, nil, nil, nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	code, err = p.processDRWADestinationOriginal(incoming, nil, nil, destination, nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
}

// TEST ONLY SP2-45/46 receiving interface. A failed downstream call has no
// side effects and never substitutes an ordinary fallback or authority.
type fresh19UnavailableDestinationExecutor struct {
	process.SmartContractProcessor
	calls int
	err   error
}

func (o *fresh19UnavailableDestinationExecutor) ExecuteDRWANativeDestinationOriginal(_ *nativeTx.Transaction, _ state.UserAccountHandler, _ []byte) (vmcommon.ReturnCode, error) {
	o.calls++
	return vmcommon.ExecutionFailed, o.err
}

func TestQualFresh19DestinationOwnerFailurePropagates(t *testing.T) {
	coord, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	local, remote := bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 32)
	destination := &fresh19OrdinaryAccountView{address: local}
	incoming := &nativeTx.Transaction{SndAddr: remote, RcvAddr: local, Value: big.NewInt(0)}
	cause := errors.New("test-only destination consumer unavailable")
	owner := &fresh19UnavailableDestinationExecutor{err: errors.Join(vm.ErrDRWAExecution, cause)}
	p := &txProcessor{baseTxProcessor: &baseTxProcessor{shardCoordinator: coord, scProcessor: owner}}

	// No authority or actual reservation is supplied. An absent internal
	// reservation descriptor must never reach the downstream consumer.
	code, err := p.processDRWADestinationOriginal(incoming, nil, nil, destination, &nativeDestinationReservation{})
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Zero(t, owner.calls)

	code, err = p.processDRWADestinationOriginal(incoming, nil, nil, destination, nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.Same(t, owner.err, err)
	require.ErrorIs(t, err, cause)
	require.Equal(t, 1, owner.calls)
}

func TestQualFresh19NativeAuthenticationMissingOriginal(t *testing.T) {
	// TEST ONLY empty original and unconfigured source object. The
	// authentication service is never invoked or supplied any credential.
	p := &txProcessor{drwaOriginalSource: &NativeValidationSource{}}
	auth, err := p.authenticateDRWANativeOriginal(nil, nil, process.MoveBalance, false)
	require.Nil(t, auth)
	require.ErrorIs(t, err, ErrLeaseOriginalNotAuthenticated)
}

// TEST ONLY SP2-43/44 executor marker. It owns no actual holder decisions.
type fresh19UnavailableDecisionExecutor struct {
	process.SmartContractProcessor
	calls int
}

func (o *fresh19UnavailableDecisionExecutor) ExecuteDRWAHolderDecisionOriginal(_ *nativeTx.Transaction, _, _ state.UserAccountHandler, _ *LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	o.calls++
	return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
}

func TestQualFresh19DecisionOwnerCannotSubstituteForSource(t *testing.T) {
	coord, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	owner := &fresh19UnavailableDecisionExecutor{}
	p := &txProcessor{baseTxProcessor: &baseTxProcessor{scProcessor: owner, shardCoordinator: coord}}
	local := bytes.Repeat([]byte{4}, 32)
	other := bytes.Repeat([]byte{8}, 32)
	tx := &nativeTx.Transaction{SndAddr: local, RcvAddr: other, Value: big.NewInt(0)}
	code, err := p.processDRWAHolderDecisionOriginal(tx, nil, process.MoveBalance, false,
		&fresh19OrdinaryAccountView{address: local}, &fresh19OrdinaryAccountView{address: other})
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, ErrLeaseOriginalSourceIncomplete)
	require.Zero(t, owner.calls)
}
