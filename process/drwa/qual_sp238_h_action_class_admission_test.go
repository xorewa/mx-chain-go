package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// The activation's write refuses a class list by its size: the subjects and
// names of the token-subject classes together must fit one record, and each
// subject repeats the token identifier (activationRecords.go,
// writeActivationInHeader). The committed list's own encoding does not carry
// the identifier, so a list could be admitted at genesis and then make every
// activation fail INSIDE its write - an execution failure where nothing a
// caller sends is at fault. The admission of the list therefore refuses any
// list the write would refuse for the longest token identifier the native
// rule admits (17 bytes: vm-common common.go, identifierMaxLength = ticker of
// at most 10, a hyphen, 6 characters), under the same record bound.
//
// Shown at the boundary, for one record bound: the largest list the
// admission accepts is accepted by the write's rule for a 17-byte
// identifier; one class more fits the list's own encoding (it was admitted
// before this check) and is refused by the admission and by the write's
// rule alike.
func TestQualSP238ActionClassListThatTheActivationWouldRefuseIsRefusedAtAdmission(t *testing.T) {
	const bound = 4096
	codec, err := newRegistrationRecords(integrationtests.CreateInMemoryShardAccountsDB(), &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), bound)
	require.NoError(t, err)
	longest := bytes.Repeat([]byte("A"), 10)
	longest = append(longest, []byte("-abcdef")...)
	require.Len(t, longest, longestTokenIdentifier)
	require.True(t, vmcommon.ValidateToken(longest), "the longest identifier the native rule admits")
	require.False(t, vmcommon.ValidateToken(append([]byte("A"), longest...)), "one character more is no identifier")
	list := func(n int) []config.DRWAActionClass {
		classes := make([]config.DRWAActionClass, n)
		for i := range classes {
			classes[i] = config.DRWAActionClass{Name: fmt.Sprintf("TEST_TOKEN_CLASS_%03d", i), SubjectKind: byte(governedSubjectToken), TokenAffecting: true}
		}
		return classes
	}
	writeAdmits := func(classes []config.DRWAActionClass) bool {
		decoded := make([]activationActionClass, 0, len(classes))
		for _, class := range classes {
			subject, e := codec.frame([]byte{class.SubjectKind}, longest)
			require.NoError(t, e)
			decoded = append(decoded, activationActionClass{subject, []byte(class.Name)})
		}
		return activationClassesFit(codec, decoded)
	}
	largest := 0
	for n := 1; n < bound; n++ {
		if _, e := encodeActionClasses(codec, list(n)); e != nil {
			break
		}
		largest = n
	}
	require.NotZero(t, largest)
	require.True(t, writeAdmits(list(largest)), "%d classes: admitted, and the write's rule admits them", largest)
	_, err = encodeActionClasses(codec, list(largest+1))
	require.ErrorIs(t, err, ErrActionClasses)
	require.False(t, writeAdmits(list(largest+1)), "%d classes: the write would refuse them", largest+1)
	// The refusal is this check's, not the encoding's: the same list of
	// classes fits the list's own record.
	frames := make([][]byte, largest+1)
	for i, class := range list(largest + 1) {
		frames[i], err = codec.frame([]byte(class.Name), []byte{class.SubjectKind}, []byte{1})
		require.NoError(t, err)
	}
	_, err = codec.frame(frames...)
	require.NoError(t, err, "one class more still fits the committed list's record")
	t.Logf("SP2-38_ACTION_CLASS_ADMISSION record bound %d, 20-byte names, 17-byte identifier: %d token-subject classes admitted, %d refused", bound, largest, largest+1)
	// A list whose classes are not token-subject is not counted by the
	// write and is not refused here for its size.
	network := list(largest + 1)
	for i := range network {
		network[i].SubjectKind, network[i].TokenAffecting = byte(governedSubjectNetwork), false
	}
	_, err = encodeActionClasses(codec, network)
	require.NoError(t, err)
}
