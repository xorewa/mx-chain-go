package drwa

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-38, owner decision 53 (option A): the reserved manager identity is
// upstream's reserved system-contract form with index 7, committed once by the
// metachain genesis, read back by every consumer through one reader, and never
// changed.

func sp238Genesis(t *testing.T) state.AccountsAdapter {
	t.Helper()
	db := qualGenesisAccounts(t, false)
	input, limits := qualStageAData(t)
	require.NoError(t, InitializeProgrammeGenesis(db, input, limits, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 17))
	return db
}

func TestQualSP238ReservedManagerIdentityAndForm(t *testing.T) {
	literal := append(append(append(make([]byte, 8), 0, 1), make([]byte, 19)...), 7, 255, 255)
	require.Equal(t, literal, vm.DRWAManagerAddress)
	require.Len(t, vm.DRWAManagerAddress, 32)
	copied := ReservedManagerAddress()
	copied[0] = 9
	require.Equal(t, literal, ReservedManagerAddress(), "callers receive a copy")
	// Upstream's reserved form: a metachain system address, differing from
	// each upstream system contract in the index byte only.
	require.True(t, core.IsSmartContractOnMetachain(literal[len(literal)-2:], literal))
	require.True(t, core.IsSmartContractAddress(literal))
	for name, upstream := range map[string][]byte{"staking": vm.StakingSCAddress, "validator": vm.ValidatorSCAddress, "ESDT": vm.ESDTSCAddress,
		"governance": vm.GovernanceSCAddress, "delegation manager": vm.DelegationManagerSCAddress} {
		require.NotEqual(t, upstream, literal, name)
		require.Equal(t, upstream[:29], literal[:29], name)
		require.Equal(t, upstream[30:], literal[30:], name)
	}
	for name, other := range map[string][]byte{"jailing": vm.JailingAddress, "end of epoch": vm.EndOfEpochAddress,
		"first delegation": vm.FirstDelegationSCAddress, "system account": core.SystemAccountAddress} {
		require.NotEqual(t, other, literal, name)
	}
}

func TestQualSP238ReservedManagerIsCommittedOnceAndReadEverywhereTheSame(t *testing.T) {
	db := sp238Genesis(t)
	committed, err := CommittedReservedManager(db)
	require.NoError(t, err)
	require.Equal(t, vm.DRWAManagerAddress, committed)
	committed[0] = 9
	again, err := CommittedReservedManager(db)
	require.NoError(t, err)
	require.Equal(t, vm.DRWAManagerAddress, again, "a copy each time")

	// After commit and on a reopened store: the same identity.
	root, err := db.Commit()
	require.NoError(t, err)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	again, err = CommittedReservedManager(db)
	require.NoError(t, err)
	require.Equal(t, vm.DRWAManagerAddress, again)

	// A store that says otherwise is not acted on.
	plant := func(value []byte) {
		account, loadErr := db.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, loadErr)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte(reservedManagerKey), value))
		require.NoError(t, db.SaveAccount(account))
	}
	other := bytes.Clone(vm.DRWAManagerAddress)
	other[29] = 5
	for label, value := range map[string][]byte{"another index": other, "a user key": bytes.Repeat([]byte{3}, 32), "short": vm.DRWAManagerAddress[:31],
		"removed": nil} {
		snapshot := db.JournalLen()
		plant(value)
		_, err = CommittedReservedManager(db)
		require.ErrorIs(t, err, ErrReservedManager, label)
		require.NoError(t, db.RevertToSnapshot(snapshot))
	}
	_, err = CommittedReservedManager(db)
	require.NoError(t, err)

	// A store whose genesis did not commit it; no store; unreadable stores.
	_, err = CommittedReservedManager(qualGenesisAccounts(t, false))
	require.ErrorIs(t, err, ErrReservedManager)
	_, err = CommittedReservedManager(nil)
	require.ErrorIs(t, err, ErrReservedManager)
	fault := errors.New("selected read fault")
	_, err = CommittedReservedManager(&stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) { return nil, fault }})
	require.ErrorIs(t, err, fault)
	require.ErrorIs(t, err, ErrReservedManager)
	_, err = CommittedReservedManager(&stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
		return &stateMock.PeerAccountHandlerMock{}, nil
	}})
	require.ErrorIs(t, err, ErrReservedManager)
	_, err = CommittedReservedManager(&stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
		return &stateMock.StateUserAccountHandlerStub{RetrieveValueCalled: func([]byte) ([]byte, uint32, error) { return nil, 0, fault }}, nil
	}})
	require.ErrorIs(t, err, fault)
}

func TestQualSP238ReservedManagerMustBeFreeAtGenesis(t *testing.T) {
	db := qualGenesisAccounts(t, false)
	upstream := [][]byte{vm.StakingSCAddress, vm.ValidatorSCAddress, vm.ESDTSCAddress, vm.GovernanceSCAddress, vm.DelegationManagerSCAddress}
	require.NoError(t, CheckReservedManagerFree(db, upstream), "nothing at the address")
	require.NoError(t, CheckReservedManagerFree(db, nil))
	require.ErrorIs(t, CheckReservedManagerFree(db, append(upstream, ReservedManagerAddress())), ErrReservedManager,
		"a system contract registered at the address")
	require.ErrorIs(t, CheckReservedManagerFree(nil, upstream), ErrReservedManager)

	// An account without code (someone sent value there) does not occupy it.
	account, err := db.LoadAccount(vm.DRWAManagerAddress)
	require.NoError(t, err)
	require.NoError(t, db.SaveAccount(account))
	require.NoError(t, CheckReservedManagerFree(db, upstream))
	// Code at the address does.
	account, err = db.LoadAccount(vm.DRWAManagerAddress)
	require.NoError(t, err)
	account.(state.UserAccountHandler).SetCode([]byte("deploy"))
	require.NoError(t, db.SaveAccount(account))
	require.ErrorIs(t, CheckReservedManagerFree(db, upstream), ErrReservedManager)

	for label, stub := range map[string]*stateMock.AccountsStub{
		"code metadata only": {GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
			return &stateMock.StateUserAccountHandlerStub{GetCodeMetadataCalled: func() []byte { return []byte{1, 0} }}, nil
		}},
		"not a user account": {GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
			return &stateMock.PeerAccountHandlerMock{}, nil
		}},
		"unreadable": {GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) { return nil, errors.New("fault") }},
	} {
		require.ErrorIs(t, CheckReservedManagerFree(stub, upstream), ErrReservedManager, label)
	}
}

// Immutable: in the product source the committed parameter has one writer, the
// genesis write set, and one reader. A new use of the key must be added here
// with its reason.
func TestQualSP238ReservedManagerKeyHasOneWriterAndOneReader(t *testing.T) {
	allowed := map[string]string{
		"reservedManager.go":         "the key, the reader and the genesis collision check",
		"initialProgrammeGenesis.go": "the genesis write set, the only writer",
	}
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	found := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		raw, readErr := os.ReadFile(file)
		require.NoError(t, readErr)
		if strings.Contains(string(raw), "reservedManagerKey") || strings.Contains(string(raw), "DRWA@param@reservedManager") {
			found[file] = true
			require.Contains(t, allowed, file, "an unlisted use of the reserved manager parameter")
		}
	}
	require.Len(t, found, len(allowed))
}
