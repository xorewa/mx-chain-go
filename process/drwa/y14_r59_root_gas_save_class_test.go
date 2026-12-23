package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type y14R59GasSaveStore struct {
	state.AccountsAdapter
	key   []byte
	fault error
}

func (s *y14R59GasSaveStore) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	account, err := s.AccountsAdapter.GetExistingAccount(address)
	if err != nil || !bytes.Equal(address, core.SystemAccountAddress) {
		return account, err
	}
	return &y14R59GasSaveAccount{UserAccountHandler: account.(state.UserAccountHandler), store: s}, nil
}

type y14R59GasSaveAccount struct {
	state.UserAccountHandler
	store *y14R59GasSaveStore
}

func (a *y14R59GasSaveAccount) SaveKeyValue(key, value []byte) error {
	if bytes.Equal(key, a.store.key) {
		return a.store.fault
	}
	return a.UserAccountHandler.SaveKeyValue(key, value)
}

func TestY14R59RootGasStartPreservesNativeSaveFailure(t *testing.T) {
	for _, name := range []string{"phase record", "aggregate ledger"} {
		t.Run(name, func(t *testing.T) {
			meta := newSP222Node(t, core.MetachainShardId, true)
			source, _ := x54TestOnlyRootSelection(t)
			writer, boundary := x54RootWriter(t, meta.store, source)
			require.NoError(t, writer.WriteInitial())
			_, _, err := boundary.Commit()
			require.NoError(t, err)

			cause := errors.New("test-only root gas native save unavailable")
			fault := vm.DRWALocalRecordFault("test-only root gas save", cause)
			store := &y14R59GasSaveStore{AccountsAdapter: meta.store, fault: fault}
			writer, _ = x54RootWriter(t, store, source)
			quote := &x43R5Quote{value: RootGasQuote{PriceIdentity: bytes.Repeat([]byte{0x19}, common.HashSize)}}
			for i := range quote.value.Phases {
				quote.value.Phases[i] = RootGasPhaseQuote{Source: 1000, Destination: 40, Success: 20, Refund: 20, Completion: 40}
			}
			quote.value.Phases[4] = RootGasPhaseQuote{Source: 1000}
			owner, err := NewRootGasPhaseOwner(writer, quote, &x43R5Emitter{}, 4096)
			require.NoError(t, err)
			built, err := writer.selected()
			require.NoError(t, err)
			store.key = owner.key(built)
			if name == "aggregate ledger" {
				store.key = []byte(rootGasPhaseTotalKey)
			}
			input := x43R5GasInput(source.selected, RootGasStartFunctionName, nil, 1300, 0x42)
			_, _, err = owner.Drive(input, 1300)
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}
