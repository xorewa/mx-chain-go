package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// The standing sweep of the fault class "a check on one decode, a use of
// another" (DEFECTS items 42-45), aimed at activationCallHost.installedSets:
// InstalledProgrammeAuthoritySets decodes each installed set body and checks
// its hash against the token's installation record, and installedSets then
// decodes the same bytes AGAIN and uses that second decode (the members and
// thresholds the activation's certificates are verified against).
//
// At every decode call of the read, the reader's own marshaller rewrites the
// pattern in every buffer it has been handed so far. Required at every
// position and for every pattern: the read is refused, or its answer - every
// set's identifier, version, role, owner, programme, threshold, members,
// hash, and the bundle - is exactly the undisturbed read's.
//
// The patterns: a member's public key of the first set, the first set's
// identifier, the second set's role, and the first set's installed hash in
// the token's installation record.
func TestQualSP238InstalledSetsUnderTheDecodeRewriteSweep(t *testing.T) {
	answer := func(sets []*authorityBody, bundle []byte) interface{} {
		out := []interface{}{bundle}
		for _, s := range sets {
			out = append(out, []interface{}{s.id, s.version, s.role, s.owner, s.programme, s.predecessorVersion, s.predecessorHash, s.threshold, s.members, s.hash})
		}
		return out
	}
	qualSweepDecodeRewrites(t, "installed programme authority sets", false,
		func(t *testing.T, wrap func(marshal.Marshalizer) marshal.Marshalizer) qualDecodeRewriteWorld {
			a := sp238ActivationNew(t, nil)
			plain, _, err := a.host().installedSets(a.token)
			require.NoError(t, err)
			require.Len(t, plain, 2)
			require.NotEmpty(t, plain[0].members)
			rewrites := []qualDecodeRewrite{
				qualRewriteOfFirstByte("a member's key of the first set", plain[0].members[0]),
				qualRewriteOfFirstByte("the first set's identifier", plain[0].id),
				qualRewriteOfFirstByte("the second set's role", plain[1].role),
				qualRewriteOfFirstByte("the first set's installed hash", plain[0].hash),
			}
			codec := a.w.x.codec
			codec.source.marshaller = wrap(codec.source.marshaller)
			codec.codec.marshaller = wrap(codec.codec.marshaller)
			h := a.host()
			return qualDecodeRewriteWorld{
				Read: func() (interface{}, error) {
					sets, bundle, readErr := h.installedSets(a.token)
					if readErr != nil {
						return nil, readErr
					}
					return answer(sets, bundle), nil
				},
				Rewrites: rewrites,
			}
		})
}
