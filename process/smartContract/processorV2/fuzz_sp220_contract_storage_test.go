package processorV2

import (
	"bytes"
	"slices"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// SP2-20 / P20 (Part A L6372-6375, L1005-1015; INV-0). Go-native fuzz target
// over the storage updates a smart contract returns, applied by the real
// output-account processor to a real account in a real store. The account
// holds records under the DRWA protected domain (written through the native
// account API, as the protocol owner writes them).
//
// Properties:
//  1. no record of the DRWA protected domain is created, overwritten or deleted;
//  2. an update aimed at the protected domain is refused with the native error
//     and nothing reaches the store journal;
//  3. an ordinary key, including look-alikes of the protected prefix, is
//     stored exactly as on the same account without DRWA records.

const fuzzSP220Domain = core.ProtectedKeyPrefix + "DRWA@"

var fuzzSP220Records = map[string][]byte{
	fuzzSP220Domain + "membership@TOKEN-000001":   {1},
	fuzzSP220Domain + "membershipIndex@count":     {0, 0, 0, 0, 0, 0, 0, 1},
	fuzzSP220Domain + "registry@count":            {0, 0, 0, 0, 0, 0, 0, 0},
	fuzzSP220Domain + "supply@TOKEN-000001":       []byte("protocol-owned supply record"),
	fuzzSP220Domain + "position@TOKEN-000001@abc": []byte("protocol-owned holder record"),
}

func fuzzSP220Account(t *testing.T, address []byte, withRecords bool) (*state.AccountsDB, state.UserAccountHandler) {
	t.Helper()
	db := integrationtests.CreateInMemoryShardAccountsDB()
	loaded, err := db.LoadAccount(address)
	require.NoError(t, err)
	account := loaded.(state.UserAccountHandler)
	require.NoError(t, account.SaveKeyValue([]byte("ordinary-existing-leaf"), []byte("untouched")))
	if withRecords {
		for key, value := range fuzzSP220Records {
			require.NoError(t, account.SaveKeyValue([]byte(key), value))
		}
	}
	require.NoError(t, db.SaveAccount(account))
	root, err := db.Commit()
	require.NoError(t, err)
	// Every execution builds two stores. Close each store and its storage
	// manager, or a long fuzz run exhausts the worker process.
	main, err := db.GetTrie(root)
	require.NoError(t, err)
	manager := main.GetStorageManager()
	t.Cleanup(func() {
		_ = db.Close()
		_ = manager.Close()
	})
	loaded, err = db.LoadAccount(address)
	require.NoError(t, err)
	return db, loaded.(state.UserAccountHandler)
}

func fuzzSP220Read(t *testing.T, db *state.AccountsDB, address, key []byte) []byte {
	t.Helper()
	loaded, err := db.GetExistingAccount(address)
	require.NoError(t, err)
	value, _, err := loaded.(state.UserAccountHandler).RetrieveValue(key)
	require.NoError(t, err)
	return bytes.Clone(value)
}

func FuzzSP220ContractStorageOutput(f *testing.F) {
	for _, seed := range []struct {
		first, second, value string
		system               bool
	}{
		{fuzzSP220Domain + "membership@TOKEN-000001", "", "\x00", true},
		{fuzzSP220Domain + "supply@TOKEN-000001", "", "", false},
		{fuzzSP220Domain + "new-record", "", "created", true},
		{"ordinary-key", fuzzSP220Domain + "registry@count", "\x09", true},
		{core.ProtectedKeyPrefix + process.VMStoragePrefix + "child", "", "native VM child key", false},
		{core.ProtectedKeyPrefix + process.VMStoragePrefix, "", "bare VM prefix", false},
		{"DRWA@membership@TOKEN-000001", "", "look-alike without the prefix", true},
		{"ELRON", "ELROND", "short look-alikes", false},
		{"ordinary-existing-leaf", "", "overwritten by its owner", false},
		{"ordinary-existing-leaf", "", "", true},
	} {
		f.Add([]byte(seed.first), []byte(seed.second), []byte(seed.value), seed.system)
	}
	f.Fuzz(func(t *testing.T, first, second, value []byte, system bool) {
		// The fuzz engine hands over slices of one shared buffer. The native
		// trackable data trie appends its identifier to the caller's key slice
		// (upstream trackableDataTrie.go, getKeyValue), which would overwrite the
		// neighbouring arguments in place. Detach every argument first.
		first = slices.Clip(bytes.Clone(first))
		second = slices.Clip(bytes.Clone(second))
		value = slices.Clip(bytes.Clone(value))
		if len(first) > 128 || len(second) > 128 || len(value) > 512 {
			t.Skip()
		}
		address := bytes.Repeat([]byte{1}, 32)
		if system {
			address = bytes.Clone(core.SystemAccountAddress)
		}
		with, withAccount := fuzzSP220Account(t, address, true)
		without, withoutAccount := fuzzSP220Account(t, address, false)

		updates := map[string]*vmcommon.StorageUpdate{string(first): {Offset: bytes.Clone(first), Data: bytes.Clone(value)}}
		if len(second) != 0 && !bytes.Equal(first, second) {
			updates[string(second)] = &vmcommon.StorageUpdate{Offset: bytes.Clone(second), Data: bytes.Clone(value)}
		}
		aimed := false
		for key := range updates {
			allowed := process.IsAllowedToSaveUnderKey([]byte(key))
			aimed = aimed || !allowed
			if bytes.HasPrefix([]byte(key), []byte(fuzzSP220Domain)) {
				require.False(t, allowed, "the DRWA domain is never a contract-writable key")
				require.False(t, vmcommon.IsAllowedToSaveUnderKey([]byte(key)))
			}
		}

		processor := &VMOutputAccountsProcessor{}
		actual := processor.processStorageUpdatesStep(withAccount, &vmcommon.OutputAccount{Address: address, StorageUpdates: updates})
		expected := processor.processStorageUpdatesStep(withoutAccount, &vmcommon.OutputAccount{Address: address, StorageUpdates: updates})
		require.Equal(t, expected, actual, "the same native result with and without DRWA records")

		if aimed {
			// Property 2. The native processor stops; its caller reverts and
			// saves nothing, so the journal stays empty.
			require.ErrorIs(t, actual, process.ErrNotAllowedToWriteUnderProtectedKey)
			require.Zero(t, with.JournalLen())
		} else {
			require.NoError(t, actual)
			require.NoError(t, with.SaveAccount(withAccount))
			require.NoError(t, without.SaveAccount(withoutAccount))
			_, err := with.Commit()
			require.NoError(t, err)
			_, err = without.Commit()
			require.NoError(t, err)
			// Property 3.
			for key := range updates {
				require.Equal(t, fuzzSP220Read(t, without, address, []byte(key)), fuzzSP220Read(t, with, address, []byte(key)))
			}
		}

		// Property 1.
		for key, record := range fuzzSP220Records {
			require.Equal(t, record, fuzzSP220Read(t, with, address, []byte(key)), key)
		}
		for key := range updates {
			if bytes.HasPrefix([]byte(key), []byte(fuzzSP220Domain)) {
				require.Equal(t, fuzzSP220Records[key], fuzzSP220Read(t, with, address, []byte(key)), "no DRWA key was created or changed")
			}
		}
	})
}
