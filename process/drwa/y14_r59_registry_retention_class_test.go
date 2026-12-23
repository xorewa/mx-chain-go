package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y14R59RetentionTrie struct {
	common.Trie
	fault    error
	faultKey []byte
}

func (tr *y14R59RetentionTrie) IsInterfaceNil() bool { return tr == nil }

func (tr *y14R59RetentionTrie) Get(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, tr.faultKey) {
		return nil, 0, tr.fault
	}
	return nil, 0, nil
}

type y14R59RetentionTracker struct {
	state.DataTrieTracker
	trie       common.Trie
	faultKey   []byte
	fault      error
	values     map[string][]byte
	emptyCount bool
}

func (tr *y14R59RetentionTracker) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, tr.faultKey) {
		return nil, 0, tr.fault
	}
	if value, found := tr.values[string(key)]; found {
		return value, 0, nil
	}
	if bytes.Equal(key, []byte(localMembershipCountKey)) && !tr.emptyCount {
		return make([]byte, 8), 0, nil
	}
	return nil, 0, nil
}

func TestY14R59RetentionCountPreservesTrieFailure(t *testing.T) {
	cause := errors.New("test-only retained count unavailable")
	fault := vm.DRWALocalRecordFault("test-only retention count", cause)
	reader := &holderPriorReader{codec: &registrationRecords{hasher: blake2b.NewBlake2b()}}
	tracker := &y14R59RetentionTracker{faultKey: []byte(registryRecordedCountKey), fault: fault}
	settlement := &registrySettlement{importer: &FinalityImport{args: ArgsFinalityImport{RecipientEvidenceBytes: 4096}}}
	err := settlement.readRetentionOrigins(reader, tracker, map[string]struct{}{}, nil)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func (tr *y14R59RetentionTracker) DataTrie() common.DataTrieHandler {
	return tr.trie
}

// A missing local trie node cannot be reported as a bad registry delta.
func TestY14R59RetentionAnchorPreservesTrieFailure(t *testing.T) {
	cause := errors.New("test-only retained trie node unavailable")
	fault := vm.DRWALocalRecordFault("test-only retention trie", cause)
	reader := &holderPriorReader{codec: &registrationRecords{hasher: blake2b.NewBlake2b()}}
	tracker := &y14R59RetentionTracker{trie: &y14R59RetentionTrie{fault: fault, faultKey: []byte(registryRetentionAnchorKey)}}
	_, _, err := readRegistryRetentionAnchor(reader, tracker)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestY14R59RetentionMissingCountPreservesTrieFailure(t *testing.T) {
	cause := errors.New("test-only retained count node unavailable")
	fault := vm.DRWALocalRecordFault("test-only retention count node", cause)
	reader := &holderPriorReader{codec: &registrationRecords{hasher: blake2b.NewBlake2b()}}
	tracker := &y14R59RetentionTracker{emptyCount: true,
		trie: &y14R59RetentionTrie{fault: fault, faultKey: []byte(localMembershipCountKey)}}
	_, _, err := readRegistryRetentionAnchor(reader, tracker)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestY14R59RetentionInventoryPreservesNativeReadFailures(t *testing.T) {
	token := []byte("ABC-123456")
	codec := &registrationRecords{hasher: blake2b.NewBlake2b(), marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	reader := &holderPriorReader{codec: codec}
	ordinal := registryPendingOrdinalKey(0)
	record, err := (&pendingFinalRecords{codec: codec}).key("pending", registryFinalKey(token))
	require.NoError(t, err)
	var one [8]byte
	binary.BigEndian.PutUint64(one[:], 1)
	values := map[string][]byte{registryRecordedCountKey: one[:], string(ordinal): token}
	for _, tc := range []struct {
		name     string
		faultKey []byte
		trieKey  []byte
	}{
		{name: "missing count node", trieKey: []byte(localMembershipCountKey)},
		{name: "pending index read", faultKey: ordinal},
		{name: "pending marker read", faultKey: shardMemberKey(token)},
		{name: "pending record read", faultKey: record},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := errors.New("test-only retained inventory unavailable")
			fault := vm.DRWALocalRecordFault("test-only retention inventory", cause)
			tracker := &y14R59RetentionTracker{values: values, faultKey: tc.faultKey, fault: fault,
				emptyCount: tc.name == "missing count node",
				trie:       &y14R59RetentionTrie{fault: fault, faultKey: tc.trieKey}}
			settlement := &registrySettlement{importer: &FinalityImport{args: ArgsFinalityImport{RecipientEvidenceBytes: 4096}}, maxTokens: 10}
			err := settlement.readRetentionOrigins(reader, tracker, map[string]struct{}{}, nil)
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}
