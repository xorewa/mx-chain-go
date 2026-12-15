package drwa

import (
	"bytes"
	"math/big"
	"reflect"
	"slices"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// SP2-20 / P20 (Part A L6372-6375, L1005-1015; Plan L579; INV-0). Go-native
// fuzz target over user-selected keys and values written through the real
// pinned SaveKeyValue and SetUserName built-ins, into the system account, its
// 32-byte address family and an ordinary account. Two real stores start from
// the same ordinary state; only one holds DRWA protected records.
//
// Properties:
//  1. no protected DRWA record is created, overwritten or deleted;
//  2. a write aimed at the protected domain is refused with the native error
//     and leaves no journal entry;
//  3. an ordinary key, including look-alikes of the protected prefix, gives
//     the same output, gas, error and stored value as on the store without
//     DRWA records.

const fuzzSP220Token = "TOKEN-000001"

type fuzzSP220Store struct {
	fixture   *qualReaderFixture
	protected *protectedState
}

func fuzzSP220PlainStore(t *testing.T, auto bool) *fuzzSP220Store {
	t.Helper()
	f := qualNativeReaderFixture(t, auto, 0)
	a, err := f.adb.LoadAccount(bytes.Clone(core.SystemAccountAddress))
	require.NoError(t, err)
	u := a.(state.UserAccountHandler)
	require.NoError(t, u.SaveKeyValue([]byte("ordinary-existing-leaf"), []byte("untouched")))
	require.NoError(t, f.adb.SaveAccount(u))
	_, err = f.adb.Commit()
	require.NoError(t, err)
	return &fuzzSP220Store{fixture: f}
}

func fuzzSP220ProtectedStore(t *testing.T, auto bool) *fuzzSP220Store {
	t.Helper()
	f, s := qualProtectedFixture(t, auto)
	require.NoError(t, s.materializeMembership([]byte(fuzzSP220Token)))
	_, err := f.adb.Commit()
	require.NoError(t, err)
	return &fuzzSP220Store{fixture: f, protected: s}
}

// fuzzSP220ProtectedKeys are the protocol-owned records this store holds.
func fuzzSP220ProtectedKeys(t *testing.T) [][]byte {
	t.Helper()
	marker, err := membershipKey([]byte(fuzzSP220Token))
	require.NoError(t, err)
	return [][]byte{marker, []byte(localMembershipCountKey), localMembershipEntryKey(0)}
}

func (s *fuzzSP220Store) read(t *testing.T, address, key []byte) []byte {
	t.Helper()
	a, err := s.fixture.adb.GetExistingAccount(address)
	if err != nil {
		return nil
	}
	u := a.(state.UserAccountHandler)
	if u.DataTrie() == nil || len(u.GetRootHash()) == 0 {
		return nil
	}
	value, _, err := u.RetrieveValue(key)
	require.NoError(t, err)
	return bytes.Clone(value)
}

func (s *fuzzSP220Store) records(t *testing.T) [][]byte {
	t.Helper()
	keys := fuzzSP220ProtectedKeys(t)
	values := make([][]byte, len(keys))
	for i, key := range keys {
		values[i] = s.read(t, core.SystemAccountAddress, key)
	}
	return values
}

func fuzzSP220Address(selector uint16, ordinary []byte) []byte {
	switch selector % 3 {
	case 0:
		return bytes.Clone(core.SystemAccountAddress)
	case 1:
		address := bytes.Clone(core.SystemAccountAddress)
		address[30], address[31] = byte(selector>>8), byte(selector)
		return address
	default:
		return bytes.Clone(ordinary)
	}
}

type fuzzSP220Result struct {
	output *vmcommon.VMOutput
	err    error
	saved  bool
}

func (s *fuzzSP220Store) call(t *testing.T, function vmcommon.BuiltinFunction, address, caller []byte, gas uint64, arguments [][]byte) fuzzSP220Result {
	t.Helper()
	journal := s.fixture.adb.JournalLen()
	a, err := s.fixture.adb.LoadAccount(address)
	require.NoError(t, err)
	cloned := make([][]byte, len(arguments))
	for i := range arguments {
		cloned[i] = bytes.Clone(arguments[i])
	}
	output, callErr := function.ProcessBuiltinFunction(nil, a.(vmcommon.UserAccountHandler), &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(caller), CallValue: big.NewInt(0), GasProvided: gas, Arguments: cloned}, RecipientAddr: bytes.Clone(address)})
	result := fuzzSP220Result{output: output, err: callErr}
	if callErr != nil {
		// The native caller (the hook) saves nothing after a built-in error.
		require.Equal(t, journal, s.fixture.adb.JournalLen(), "a refused write leaves no journal entry")
		return result
	}
	require.NoError(t, s.fixture.adb.SaveAccount(a))
	result.saved = true
	return result
}

func FuzzSP220ProtectedStateStorageWrites(f *testing.F) {
	marker := core.ProtectedKeyPrefix + "DRWA@membership@" + fuzzSP220Token
	for _, seed := range []struct {
		key, value, second string
		selector           uint16
		gas                uint32
		mode               uint8
	}{
		{marker, "\x00", "", 0, 1000, 0},
		{marker, "", "", 1, 1000, 0},
		{core.ProtectedKeyPrefix + "DRWA@membershipIndex@count", "\x00\x00\x00\x00\x00\x00\x00\x09", "", 0, 100000, 0},
		{core.ProtectedKeyPrefix + "DRWA@registry@count", "\x01", "", 2, 100000, 0},
		{"DRWA@membership@" + fuzzSP220Token, "public", "", 0, 1000, 0},
		{"ELRON", "look-alike shorter than the prefix", "", 0, 1000, 0},
		{"elrondDRWA@membership@" + fuzzSP220Token, "case look-alike", "", 2, 1000, 0},
		{"ordinary-existing-leaf", "overwritten by its owner", marker, 0, 100000, 0},
		{"ordinary", "value", core.ProtectedKeyPrefix + "VM@child", 2, 100000, 0},
		{"", "", "", 2, 0, 0},
		{"ordinary", "no gas", "", 2, 1, 0},
		{"user.name", "", "", 2, 1000, 1},
		{marker, "", "", 0, 1000, 1},
	} {
		f.Add([]byte(seed.key), []byte(seed.value), []byte(seed.second), seed.selector, seed.gas, seed.mode)
	}
	// Keep a regression seed for every production descendant in the
	// independently reconciled literal census. The two logical finality
	// classes are stored below the protected pending-final owner.
	for _, domain := range sp220ExpectedLiteralDomains {
		key := core.ProtectedKeyPrefix + domain
		if domain == sp220LogicalEmergencyHead || domain == sp220LogicalHolderDecision {
			key = pendingFinalPrefix + "final@" + domain
		}
		f.Add([]byte(key), []byte("attempted overwrite"), []byte(nil), uint16(0), uint32(100000), uint8(0))
	}
	f.Fuzz(func(t *testing.T, key, value, second []byte, selector uint16, gas uint32, mode uint8) {
		// The fuzz engine hands over slices of one shared buffer. The native
		// trackable data trie appends its identifier to the caller's key slice
		// (upstream trackableDataTrie.go, getKeyValue), which would overwrite the
		// neighbouring arguments in place. Detach every argument first.
		key = slices.Clip(bytes.Clone(key))
		value = slices.Clip(bytes.Clone(value))
		second = slices.Clip(bytes.Clone(second))
		if len(key) > 128 || len(value) > 512 || len(second) > 128 {
			t.Skip()
		}
		auto := mode&2 != 0
		with, without := fuzzSP220ProtectedStore(t, auto), fuzzSP220PlainStore(t, auto)
		address := fuzzSP220Address(selector, with.fixture.address)
		before := with.records(t)
		require.NotEmpty(t, before[0], "the protected fixture holds its records")

		var function vmcommon.BuiltinFunction
		var err error
		caller, arguments := address, [][]byte{key, value}
		if len(second) != 0 {
			arguments = append(arguments, second, value)
		}
		if mode&1 == 0 {
			function, err = builtInFunctions.NewSaveKeyValueStorageFunc(vmcommon.BaseOperationCost{StorePerByte: 1, PersistPerByte: 1, DataCopyPerByte: 1}, 1, with.fixture.args.EnableEpochsHandler)
		} else {
			caller = bytes.Repeat([]byte{7}, 32)
			function, err = builtInFunctions.NewSaveUserNameFunc(1, map[string]struct{}{string(caller): {}}, map[string]struct{}{string(caller): {}}, with.fixture.args.EnableEpochsHandler)
			arguments = [][]byte{key}
		}
		require.NoError(t, err)

		aimed := false
		if mode&1 == 0 {
			for i := 0; i < len(arguments); i += 2 {
				refused := !vmcommon.IsAllowedToSaveUnderKey(arguments[i])
				aimed = aimed || refused
				if bytes.HasPrefix(arguments[i], []byte(core.ProtectedKeyPrefix+"DRWA@")) {
					require.True(t, refused, "the DRWA domain is inside the native protected domain")
					require.False(t, process.IsAllowedToSaveUnderKey(arguments[i]), "also for contract storage")
				}
			}
		}

		protectedBefore := make([][]byte, 0, len(arguments))
		for _, argument := range arguments {
			protectedBefore = append(protectedBefore, with.read(t, address, argument))
		}
		actual := with.call(t, function, address, caller, uint64(gas), arguments)
		expected := without.call(t, function, address, caller, uint64(gas), arguments)

		// Property 3 (and the native result of a refusal): same output and error.
		require.Equal(t, expected.err, actual.err)
		require.True(t, reflect.DeepEqual(expected.output, actual.output), "output and gas equal the store without DRWA records")
		if aimed {
			// Property 2.
			require.ErrorIs(t, actual.err, builtInFunctions.ErrOperationNotPermitted)
			require.Nil(t, actual.output)
			require.False(t, actual.saved)
			require.NoError(t, with.fixture.adb.RevertToSnapshot(0))
		}
		if actual.saved && mode&1 == 0 {
			for i := 0; i < len(arguments); i += 2 {
				require.Equal(t, without.read(t, address, arguments[i]), with.read(t, address, arguments[i]))
			}
		}

		// Property 1: the records are byte-identical, membership still reads, and
		// no key of the DRWA domain appeared or changed under the written account.
		require.Equal(t, before, with.records(t))
		present, err := with.protected.membership([]byte(fuzzSP220Token))
		require.NoError(t, err)
		require.True(t, present)
		for i, argument := range arguments {
			if bytes.HasPrefix(argument, []byte(core.ProtectedKeyPrefix+"DRWA@")) {
				require.Equal(t, protectedBefore[i], with.read(t, address, argument))
			}
		}
		_, err = with.fixture.adb.Commit()
		require.NoError(t, err)
		require.Equal(t, before, with.records(t), "also after commit")
	})
}
