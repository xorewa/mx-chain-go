package trackableDataTrie_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/dataTrieValue"
	"github.com/multiversx/mx-chain-go/state/trackableDataTrie"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
)

type ordinaryGeneralTrie struct {
	common.Trie
}

// The fixture uses only one ordinary pending key; each unavailable dependency
// reports an ordinary I/O error before any data is persisted.
func TestQualF1OrdinaryTrieFirstOperationUnavailable(t *testing.T) {
	for _, step := range []string{"recreate", "lookup", "update", "encode", "existingDecode", "migrationDelete"} {
		t.Run(step, func(t *testing.T) {
			unavailable := errors.New("ordinary fixture dependency unavailable")
			hasher := blake2b.NewBlake2b()
			flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.FixDataTrieLeafValidationFlag)
			if step == "encode" || step == "existingDecode" || step == "migrationDelete" {
				flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
			}
			healthy := &marshal.GogoProtoMarshalizer{}
			var codec marshal.Marshalizer = healthy
			if step == "encode" {
				codec = &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) {
					return nil, unavailable
				}}
			}
			if step == "existingDecode" {
				codec = &marshallerMock.MarshalizerStub{UnmarshalCalled: func(interface{}, []byte) error {
					return unavailable
				}}
			}
			address := []byte("ordinary notebook account")
			tracker, err := trackableDataTrie.NewTrackableDataTrie(address, hasher,
				codec, flags, &stateMock.StateAccessesCollectorStub{})
			require.NoError(t, err)
			key, value := []byte("notebook/title"), []byte("draft")
			require.NoError(t, tracker.SaveKeyValue(key, value))
			lookups, updates, deletes := 0, 0, 0
			// Existing ordinary values are valid in both supported versions.
			existing := []byte("notes")
			encoded, err := healthy.Marshal(&dataTrieValue.TrieLeafData{Key: key, Address: address, Value: existing})
			require.NoError(t, err)
			legacy := append(append(append([]byte{}, existing...), key...), address...)
			backing := &trieMock.TrieStub{
				GetWithVersionCalled: func(gotKey []byte) ([]byte, uint32, uint32, error) {
					lookups++
					if step == "lookup" {
						return nil, 0, 0, unavailable
					}
					if step == "existingDecode" {
						require.Equal(t, hasher.Compute(string(key)), gotKey)
						return encoded, 1, uint32(core.AutoBalanceEnabled), nil
					}
					if step == "migrationDelete" && string(gotKey) == string(key) {
						return legacy, 1, uint32(core.NotSpecified), nil
					}
					return nil, 0, uint32(core.NotSpecified), nil
				},
				DeleteCalled: func(gotKey []byte) error {
					deletes++
					require.Equal(t, key, gotKey)
					return unavailable
				},
				UpdateWithVersionCalled: func([]byte, []byte, core.TrieNodeVersion) error {
					updates++
					return unavailable
				},
			}
			main := &trieMock.TrieStub{
				RecreateCalled: func(common.RootHashHolder) (common.Trie, error) {
					if step == "recreate" {
						return nil, unavailable
					}
					return backing, nil
				},
			}
			changes, journal, err := tracker.SaveDirtyData(main)
			require.ErrorIs(t, err, unavailable)
			require.Nil(t, changes)
			require.Nil(t, journal)
			require.True(t, tracker.HasDirtyDataKey(key))
			pending, _, err := tracker.RetrieveValue(key)
			require.NoError(t, err)
			require.Equal(t, value, pending)
			switch step {
			case "recreate":
				require.Zero(t, lookups)
				require.Zero(t, updates)
			case "lookup":
				require.Equal(t, 1, lookups)
				require.Zero(t, updates)
			case "encode":
				require.Equal(t, 2, lookups)
				require.Zero(t, updates)
			case "existingDecode":
				require.Equal(t, 1, lookups)
				require.Zero(t, updates)
			case "migrationDelete":
				require.Equal(t, 2, lookups)
				require.Zero(t, updates)
			case "update":
				require.Equal(t, 1, lookups)
				require.Equal(t, 1, updates)
			}
			if step == "migrationDelete" {
				require.Equal(t, 1, deletes)
			} else {
				require.Zero(t, deletes)
			}
		})
	}
}

// Valid ordinary encoded data is unchanged while a temporarily unavailable
// codec reports an error. No malformed bytes or protected record is involved.
func TestQualF1OrdinaryTrieReadDependencyUnavailable(t *testing.T) {
	unavailable := errors.New("ordinary fixture dependency unavailable")
	hasher := blake2b.NewBlake2b()
	healthy := &marshal.GogoProtoMarshalizer{}
	address, key, value := []byte("ordinary notebook account"), []byte("notebook/title"), []byte("draft")
	encoded, err := healthy.Marshal(&dataTrieValue.TrieLeafData{Key: key, Address: address, Value: value})
	require.NoError(t, err)
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.AutoBalanceDataTriesFlag, common.FixDataTrieLeafValidationFlag)
	storageAvailable, codecAvailable := false, true
	backing := &trieMock.TrieStub{GetWithVersionCalled: func(gotKey []byte) ([]byte, uint32, uint32, error) {
		require.Equal(t, hasher.Compute(string(key)), gotKey)
		if !storageAvailable {
			return nil, 0, 0, unavailable
		}
		return encoded, 2, uint32(core.AutoBalanceEnabled), nil
	}}
	codec := &marshallerMock.MarshalizerStub{UnmarshalCalled: func(obj interface{}, raw []byte) error {
		if !codecAvailable {
			return unavailable
		}
		return healthy.Unmarshal(obj, raw)
	}}
	reader, err := trackableDataTrie.NewTrackableDataTrie(address, hasher, codec, flags, &stateMock.StateAccessesCollectorStub{})
	require.NoError(t, err)
	reader.SetDataTrie(backing)

	_, _, err = reader.RetrieveValue(key)
	require.ErrorIs(t, err, unavailable)
	storageAvailable, codecAvailable = true, false
	_, _, err = reader.RetrieveValue(key)
	require.ErrorIs(t, err, unavailable)
	codecAvailable = true
	got, depth, err := reader.RetrieveValue(key)
	require.NoError(t, err)
	require.Equal(t, value, got)
	require.Equal(t, uint32(2), depth)
	require.False(t, reader.HasDirtyDataKey(key))
}

// A general trie without the data-trie methods is an ordinary unsupported
// dependency; the tracker cannot use it for persistence or migration.
func TestQualF1OrdinaryTrieGeneralDependency(t *testing.T) {
	tracker, err := trackableDataTrie.NewTrackableDataTrie([]byte("ordinary notebook account"), blake2b.NewBlake2b(),
		&marshal.GogoProtoMarshalizer{}, enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), &stateMock.StateAccessesCollectorStub{})
	require.NoError(t, err)
	general := &ordinaryGeneralTrie{Trie: &trieMock.TrieStub{}}
	_, dataTrie := interface{}(general).(state.DataTrie)
	require.False(t, dataTrie)
	tracker.SetDataTrie(general)
	key, value := []byte("notebook/title"), []byte("draft")
	require.NoError(t, tracker.SaveKeyValue(key, value))
	changes, journal, err := tracker.SaveDirtyData(general)
	require.ErrorContains(t, err, "invalid trie, type is")
	require.Nil(t, changes)
	require.Nil(t, journal)
	require.True(t, tracker.HasDirtyDataKey(key))
	err = tracker.MigrateDataTrieLeaves(vmcommon.ArgsMigrateDataTrieLeaves{
		OldVersion: core.NotSpecified, NewVersion: core.AutoBalanceEnabled,
		TrieMigrator: &trieMock.DataTrieMigratorStub{},
	})
	require.ErrorContains(t, err, "invalid trie, type is")
}

// Empty ordinary values represent absence rather than a serialized record in
// both versions, as observed through the existing codec unit-test seam.
func TestQualF1OrdinaryTrieEmptyValueEncoding(t *testing.T) {
	tracker, err := trackableDataTrie.NewTrackableDataTrie([]byte("ordinary notebook account"), blake2b.NewBlake2b(),
		&marshal.GogoProtoMarshalizer{}, enableEpochsHandlerMock.NewEnableEpochsHandlerStub(),
		&stateMock.StateAccessesCollectorStub{})
	require.NoError(t, err)
	for _, version := range []core.TrieNodeVersion{core.NotSpecified, core.AutoBalanceEnabled} {
		require.Nil(t, tracker.GetValueForVersion([]byte("notebook/title"), nil, version))
		require.Nil(t, tracker.GetValueForVersion([]byte("notebook/title"), []byte{}, version))
	}
}
