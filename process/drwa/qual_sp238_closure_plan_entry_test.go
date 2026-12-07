package drwa

import (
	"bytes"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-38, K.13 (Part A L14337-14351; Plan 3.10): "The genesis plan shall equal
// the plan in the consumed intent associated with the exact registered
// token. Denial must not commit activation/genesis state." Through the real
// processor and the real activation entry: a genesis CEB that is in every
// other respect the token's valid genesis CEB — same token, epoch, family,
// installed authority sets — and carries the OTHER closure plan, presented
// with certificates of the token's authority sets over exactly that CEB, is
// an ordinary denial; the token stays BootstrapDeny and nothing of the
// activation is written. The valid CEB with the intent's plan activates in
// the same world's form (TestQualSP238ActivationFromTheOriginalTransaction).
//
// One direction is shown here: the fixture's intent has one plan. The other
// direction (an intent of the other plan) is shown through the processor only
// if the fixture's intent can carry it; see the test's last assertion.
func TestQualSP238ActivationWithAGenesisPlanThatIsNotTheIntentsIsDenied(t *testing.T) {
	var intended, presented string
	e := sp238EntryNew(t, &sp238Entry{rawData: func(e *sp238Entry, _ []byte) []byte {
		intended = string(e.ceb.body.closurePlan)
		presented = "preserve-and-close"
		if intended == presented {
			presented = "burn-and-retire"
		}
		valid := e.ceb.body
		other := sp238NewCEB(t, string(e.token), 1, presented, func(b *cebBody) {
			b.tokenType = valid.tokenType
			b.programID = bytes.Clone(valid.programID)
			b.authorities = valid.authorities
		})
		require.NotEqual(t, e.ceb.hash, other.hash)
		// The certificates are of the token's own authority sets, over the
		// CEB that is presented: only the plan is wrong.
		return []byte(vm.DRWAActivationFunction + "@" + hexEncode(e.token) + "@" + hexEncode(other.raw) + "@" + hexEncode(e.certificates(other.hash)) + "@" + hexEncode(other.activationMaterials()))
	}})
	require.Contains(t, []string{"burn-and-retire", "preserve-and-close"}, intended)
	require.NotEqual(t, intended, presented)
	e.refused("a genesis CEB with the other closure plan")

	// The control: a CEB rebuilt in exactly the same way with the INTENT'S
	// plan, and certificates over it, activates. So the denial above is the
	// plan's and nothing else's.
	control := sp238EntryNew(t, &sp238Entry{rawData: func(e *sp238Entry, _ []byte) []byte {
		valid := e.ceb.body
		same := sp238NewCEB(t, string(e.token), 1, string(valid.closurePlan), func(b *cebBody) {
			b.tokenType = valid.tokenType
			b.programID = bytes.Clone(valid.programID)
			b.authorities = valid.authorities
		})
		require.Equal(t, e.ceb.hash, same.hash, "the rebuilt CEB with the intent's plan is the token's genesis CEB")
		return []byte(vm.DRWAActivationFunction + "@" + hexEncode(e.token) + "@" + hexEncode(same.raw) + "@" + hexEncode(e.certificates(same.hash)) + "@" + hexEncode(same.activationMaterials()))
	}})
	code, err := control.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
}
