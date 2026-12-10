package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// qualAR18RelaySeam, when set, makes qualNativeDirectHolderOwnerRefusesUnavailable
// install qualAR18RelayOwner around the real value owner and hand its world to
// run instead of its refusal assertions. Tests of this package do not run in
// parallel; a test that sets it resets it.
var qualAR18RelaySeam *qualAR18RelayHook

type qualAR18RelayHook struct {
	execute func(real *NativeDirectHolderOwner, tx *transaction.Transaction, auth *nativeValidation.LeaseOriginalAuthentication,
		input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error)
	run func(t *testing.T, w *qualAR18RelayWorld)
}

// qualAR18RelayOwner keeps every selection and check of the installed value
// owner and replaces only its execution of the authenticated original.
type qualAR18RelayOwner struct {
	*NativeDirectHolderOwner
	hook *qualAR18RelayHook
}

func (o *qualAR18RelayOwner) ExecuteOriginal(tx *transaction.Transaction, auth *nativeValidation.LeaseOriginalAuthentication,
	input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	return o.hook.execute(o.NativeDirectHolderOwner, tx, auth, input)
}

func (o *qualAR18RelayOwner) IsInterfaceNil() bool { return o == nil }

type qualAR18RelayWorld struct {
	db                            *state.AccountsDB
	store                         *qualNativeStore
	tx                            *transaction.Transaction
	process                       func(*transaction.Transaction) (vmcommon.ReturnCode, error)
	fees                          func() *big.Int
	fee                           *big.Int
	account                       func([]byte) state.UserAccountHandler
	token                         []byte
	marshalizer                   marshal.Marshalizer
	sender, recipient, relayer    []byte
	senderBalance, relayerBalance *big.Int
	nonce                         uint64
	sourceRoot, destinationRoot   []byte
	systemRoot                    []byte
	results                       func() []data.TransactionHandler
}
