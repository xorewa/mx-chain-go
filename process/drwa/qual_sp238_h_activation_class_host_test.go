package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
)

// The host of the records an activation writes into admits the counter of
// each token-subject class of the committed list for exactly the token, and
// refuses everything else: another class, a root or network class, another
// token, another domain, and every governed-action operation.
func TestQualSP238ActivationClassHostAdmitsOnlyTheCommittedTokenClasses(t *testing.T) {
	codec := sp238CEBCodec(t)
	domain, token := []byte("drwa-test-network"), []byte("TOKEN-abcdef")
	h, err := newActivationClassHost(codec, domain, sp238TestClasses())
	require.NoError(t, err)
	require.False(t, h.IsInterfaceNil())
	require.True(t, (*activationClassHost)(nil).IsInterfaceNil())
	var _ governedActionHost = h

	identity := func(domain []byte, kind byte, subject []byte, class string) []byte {
		return qualRecordFrame(domain, qualRecordFrame([]byte{kind}, subject), []byte(class))
	}
	require.NoError(t, h.Initialize(identity(domain, 1, token, "TEST_TOKEN_CLASS_A"), token))
	require.NoError(t, h.Initialize(identity(domain, 1, token, "TEST_TOKEN_CLASS_B"), token))
	for label, refused := range map[string]error{
		"a class that is not in the list":  h.Initialize(identity(domain, 1, token, "TEST_TOKEN_CLASS_C"), token),
		"a root class":                     h.Initialize(identity(domain, 3, token, "TEST_ROOT_CLASS"), token),
		"a root class as a token class":    h.Initialize(identity(domain, 1, token, "TEST_ROOT_CLASS"), token),
		"a network class":                  h.Initialize(identity(domain, 4, []byte("network"), "TEST_NETWORK_CLASS"), token),
		"another token's subject":          h.Initialize(identity(domain, 1, []byte("OTHER-abcdef"), "TEST_TOKEN_CLASS_A"), token),
		"this identity for another token":  h.Initialize(identity(domain, 1, token, "TEST_TOKEN_CLASS_A"), []byte("OTHER-abcdef")),
		"another domain":                   h.Initialize(identity([]byte("another network"), 1, token, "TEST_TOKEN_CLASS_A"), token),
		"a programme subject of the class": h.Initialize(identity(domain, 2, token, "TEST_TOKEN_CLASS_A"), token),
		"no token":                         h.Initialize(identity(domain, 1, token, "TEST_TOKEN_CLASS_A"), nil),
		"a token over the record bound":    h.Initialize(identity(domain, 1, token, "TEST_TOKEN_CLASS_A"), make([]byte, 5000)),
		"no identity":                      h.Initialize(nil, token),
	} {
		require.ErrorIs(t, refused, errGovernedActionRecord, label)
	}

	// No class owner exists: every governed-action operation is refused.
	_, _, _, err = h.Proposal([]byte("envelope"), 1)
	require.ErrorIs(t, err, errGovernedActionRecord)
	require.ErrorIs(t, h.Authorize(nil, nil, nil, nil), errGovernedActionRecord)
	_, _, err = h.Start(nil, nil, nil, nil)
	require.ErrorIs(t, err, errGovernedActionRecord)
	output, err := h.ApplyStart(nil, nil, nil, false, 0)
	require.ErrorIs(t, err, errGovernedActionRecord)
	require.Nil(t, output)
	require.ErrorIs(t, h.Cleanup(nil, nil, "", "", nil), errGovernedActionRecord)

	// Construction.
	_, err = newActivationClassHost(nil, domain, sp238TestClasses())
	require.ErrorIs(t, err, errGovernedActionRecord)
	_, err = newActivationClassHost(codec, nil, sp238TestClasses())
	require.ErrorIs(t, err, errGovernedActionRecord)
	_, err = newActivationClassHost(codec, domain, nil)
	require.ErrorIs(t, err, ErrActionClasses)
	_, err = newActivationClassHost(codec, domain, []config.DRWAActionClass{{Name: "X", SubjectKind: 9}})
	require.ErrorIs(t, err, ErrActionClasses)
}
