package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Detached readback of the existing supply certificate association. These
// are descriptive fixture fields, not an enrolled authority or state owner.
// No certificate is signed, verified or admitted.
func TestQualF1Pkg781SelectedSupplyCertificateAssociation(t *testing.T) {
	store, codec := qualRemainingCodec(t)
	root, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()
	body := supplyActionBody{
		class: supplyOrdinaryIncrease, token: []byte("FIXT-0a1b2c"),
		actionNonce: 12,
	}
	policy := supplyActionPolicy{
		domain: []byte("fixture network"), scope: []byte("fixture programme"),
		digest: []byte("fixture action digest"),
		pa: scopedAuthoritySet{id: []byte("fixture PA"), hash: []byte("fixture PA hash"), version: 3,
			predecessor: []byte("fixture PA predecessor"), predecessorVersion: 2},
		sa: scopedAuthoritySet{id: []byte("fixture SA"), hash: []byte("fixture SA hash"), version: 5,
			predecessor: []byte("fixture SA predecessor"), predecessorVersion: 4},
	}
	for _, row := range []struct {
		role string
		set  scopedAuthoritySet
		want certificateBody
	}{
		{scopedPA, policy.pa, certificateBody{
			network: []byte("fixture network"), operation: []byte("DRWA/SUPPLY_CERTIFICATE/experimental1"), version: 1,
			purpose: []byte("Program Administration Authority"), scope: []byte("fixture programme"),
			subjects: [][]byte{[]byte("FIXT-0a1b2c")}, kind: []byte{1}, payload: []byte("fixture action digest"),
			setID: []byte("fixture PA"), setHash: []byte("fixture PA hash"), setVersion: 3,
			predecessor: []byte("fixture PA predecessor"), predecessorVersion: 2, nonce: []byte{0, 0, 0, 0, 0, 0, 0, 12},
		}},
		{scopedSA, policy.sa, certificateBody{
			network: []byte("fixture network"), operation: []byte("DRWA/SUPPLY_CERTIFICATE/experimental1"), version: 1,
			purpose: []byte("Supply Authority"), scope: []byte("fixture programme"),
			subjects: [][]byte{[]byte("FIXT-0a1b2c")}, kind: []byte{1}, payload: []byte("fixture action digest"),
			setID: []byte("fixture SA"), setHash: []byte("fixture SA hash"), setVersion: 5,
			predecessor: []byte("fixture SA predecessor"), predecessorVersion: 4, nonce: []byte{0, 0, 0, 0, 0, 0, 0, 12},
		}},
	} {
		t.Run(row.role, func(t *testing.T) {
			got := supplyActionCertificateBody(body, policy, row.role, row.set)
			require.Equal(t, row.want, got)
			wire, err := encodeCertificateBody(codec, got)
			require.NoError(t, err)
			readback, err := decodeCertificateBody(codec, wire)
			require.NoError(t, err)
			require.Equal(t, row.want, readback)
		})
	}
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, store.JournalLen())
}
