package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualY11R59RegistryRetentionOriginsKeepReadCauses(t *testing.T) {
	for _, target := range []string{"nonmembership", "index", "marker", "record"} {
		t.Run(target, func(t *testing.T) {
			cause := vm.DRWALocalRecordFault("retained registry item", errors.New("synthetic selected trie outage"))
			token := []byte("TOKEN-abcdef")
			reader := &holderPriorReader{codec: &registrationRecords{hasher: sha256.NewSha256(), marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}}
			tracker := &trieMock.DataTrieTrackerStub{RetrieveValueCalled: func(key []byte) ([]byte, uint32, error) {
				switch {
				case bytes.Equal(key, []byte(localMembershipCountKey)):
					if target == "nonmembership" {
						return nil, 0, nil
					}
					return make([]byte, 8), 0, nil
				case bytes.Equal(key, []byte(registryRecordedCountKey)):
					return binary.BigEndian.AppendUint64(nil, 1), 0, nil
				case bytes.Equal(key, registryPendingOrdinalKey(0)):
					if target == "index" {
						return nil, 0, cause
					}
					return token, 0, nil
				case bytes.Equal(key, shardMemberKey(token)):
					if target == "marker" {
						return nil, 0, cause
					}
					return nil, 0, nil
				default:
					if target == "record" {
						return nil, 0, cause
					}
					return nil, 0, nil
				}
			}}
			tracker.SetDataTrie(&trieMock.TrieStub{GetCalled: func(key []byte) ([]byte, uint32, error) {
				if target == "nonmembership" && bytes.Equal(key, []byte(localMembershipCountKey)) {
					return nil, 0, cause
				}
				return nil, 0, nil
			}})
			s := &registrySettlement{importer: &FinalityImport{args: ArgsFinalityImport{RecipientEvidenceBytes: 4096}}, maxTokens: 8}
			err := s.readRetentionOrigins(reader, tracker, make(map[string]struct{}), nil)
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}

// A missing logical anchor/count still needs a complete physical absence
// proof. A failed physical trie read cannot become invalid chain content.
func TestQualY11R59RegistryRetentionAnchorKeepsPhysicalTrieFault(t *testing.T) {
	for _, target := range []string{registryRetentionAnchorKey, localMembershipCountKey} {
		t.Run(target, func(t *testing.T) {
			cause := vm.DRWALocalRecordFault("physical retention trie", errors.New("synthetic trie read outage"))
			reader := &holderPriorReader{codec: &registrationRecords{hasher: sha256.NewSha256()}}
			tracker := &trieMock.DataTrieTrackerStub{RetrieveValueCalled: func([]byte) ([]byte, uint32, error) {
				return nil, 0, nil
			}}
			tracker.SetDataTrie(&trieMock.TrieStub{GetCalled: func(key []byte) ([]byte, uint32, error) {
				if bytes.Equal(key, []byte(target)) {
					return nil, 0, cause
				}
				return nil, 0, nil
			}})
			_, _, err := readRegistryRetentionAnchor(reader, tracker)
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}
