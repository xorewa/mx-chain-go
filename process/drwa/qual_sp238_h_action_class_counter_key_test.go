package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// DEFECTS item 47. The activation initializes the counter of every
// token-subject class of the committed list under the key
// frame{network domain, subject, class name}. The list's admission must
// refuse a list for which that key, for the longest token identifier the
// native rule admits, does not fit one record - otherwise every activation
// under an admitted list is refused.
//
// The network domain is the output of the node's hasher
// (common.ComputeDRWANetworkDomain), so its length at the list's admission is
// the length the activation frames: the hasher's size.
//
// At the boundary, for a list of one token-subject class and for a list with
// further classes: the longest name the admission accepts gives a counter
// key that fits; one byte more is refused AT ADMISSION.
func TestQualSP238ActionClassWhoseCounterKeyDoesNotFitIsRefusedAtAdmission(t *testing.T) {
	const bound = 4096
	hasher := blake2b.NewBlake2b()
	codec, err := newRegistrationRecords(integrationtests.CreateInMemoryShardAccountsDB(), &marshal.GogoProtoMarshalizer{}, hasher, bound)
	require.NoError(t, err)
	domain, err := common.ComputeDRWANetworkDomain([]byte("1"), make([]byte, hasher.Size()), hasher)
	require.NoError(t, err)
	require.Len(t, domain, hasher.Size(), "the domain is a hash: one length")
	identifier := append(bytes.Repeat([]byte("A"), 10), []byte("-abcdef")...)
	require.Len(t, identifier, longestTokenIdentifier)
	subject, err := codec.frame([]byte{byte(governedSubjectToken)}, identifier)
	require.NoError(t, err)
	keyFits := func(name string) bool {
		_, e := codec.frame(domain, subject, []byte(name))
		return e == nil
	}
	for label, others := range map[string][]config.DRWAActionClass{
		"one token-subject class": nil,
		"with a network, a root and a programme class": {{Name: "A_NETWORK_CLASS", SubjectKind: byte(governedSubjectNetwork)},
			{Name: "A_ROOT_CLASS", SubjectKind: byte(governedSubjectRoot)}, {Name: "B_PROGRAMME_CLASS", SubjectKind: byte(governedSubjectProgramme)}},
	} {
		list := func(n int) []config.DRWAActionClass {
			return append(append([]config.DRWAActionClass(nil), others...),
				config.DRWAActionClass{Name: "T" + string(bytes.Repeat([]byte("N"), n-1)), SubjectKind: byte(governedSubjectToken), TokenAffecting: true})
		}
		longest := 0
		for n := 1; n <= bound; n++ {
			if _, e := encodeActionClasses(codec, list(n)); e != nil {
				break
			}
			longest = n
		}
		require.NotZero(t, longest, label)
		require.True(t, keyFits(list(longest)[len(others)].Name), "%s: the longest admitted name (%d bytes) has a counter key that fits", label, longest)
		_, err = encodeActionClasses(codec, list(longest+1))
		require.ErrorIs(t, err, ErrActionClasses, "%s: one byte more is refused at admission", label)
		t.Logf("SP2-38_CLASS_COUNTER_KEY %s: longest admitted token-subject class name %d bytes; its key fits: %v; %d bytes: key fits %v",
			label, longest, keyFits(list(longest)[len(others)].Name), longest+1, keyFits(list(longest + 1)[len(others)].Name))
	}
}
