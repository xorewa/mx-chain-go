package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Lane T coverage (Contract §6), round 2, item 7: the dependency frame of
// bindBootstrapAuthorityMessage (L523–526) cannot fail once its projection
// (L519) has framed, and the projection is computed first. Proof by the frame
// rule (frameBatch, registrationRecords.go L87–103: the sum of len(field)+2
// within the bound, then the batch size within the bound): the dependency's
// sum is the projection's sum minus (len(purpose) + 9 + vPurpose + vRole + vID
// - vNetwork - vProgramme), at least 8 bytes smaller for any lengths (v = the
// varint length of a field length, 1 or 2 at these bounds). This test checks
// that over three record bounds, every role and purpose length class, and
// programme and id lengths across the whole bound, at the longest network for
// which the projection frames: no case frames the projection and not the
// dependency. (It also checks the scope there; the scope's own unreachability
// through the caller is the containment proof in the coverage record.)
func TestQualLanetCovBootstrapDependencyNeverFailsAfterTheProjection(t *testing.T) {
	for _, maxBytes := range []int{256, 1024, 4096} {
		c := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: blake2b.NewBlake2b(), maxBytes: maxBytes}
		owner := bytes.Repeat([]byte{1}, 32)
		version, hash, proj := make([]byte, 8), make([]byte, 32), make([]byte, 32)
		found := 0
		for _, U := range []int{0, 1, 16} {
			for R := 1; R <= 64; R += 21 {
				for P := 1; P <= maxBytes; P += maxBytes / 32 {
					for I := 1; I <= maxBytes; I += 7 {
						purpose, role, id, prog := bytes.Repeat([]byte{'u'}, U), bytes.Repeat([]byte{'r'}, R), bytes.Repeat([]byte{'i'}, I), bytes.Repeat([]byte{'p'}, P)
						row, err := c.frame(purpose, role, id, version, hash)
						if err != nil {
							break
						}
						// largest N with the projection framing (monotone)
						lo, hi := 0, maxBytes
						for lo < hi {
							mid := (lo + hi + 1) / 2
							if _, e := c.frame([]byte(bootstrapAuthorityRoleMapTag), bytes.Repeat([]byte{'n'}, mid), owner, prog, row); e == nil {
								lo = mid
							} else {
								hi = mid - 1
							}
						}
						if lo == 0 {
							continue
						}
						network := bytes.Repeat([]byte{'n'}, lo)
						scope, err := c.frame(network, owner, prog)
						if err != nil {
							t.Logf("SCOPE FAILS max=%d U=%d R=%d P=%d I=%d N=%d", maxBytes, U, R, P, I, lo)
							found++
							continue
						}
						if _, err := c.frame(role, scope, id, version, hash, proj); err != nil {
							t.Logf("DEPENDENCY FAILS max=%d U=%d R=%d P=%d I=%d N=%d", maxBytes, U, R, P, I, lo)
							found++
						}
					}
				}
			}
		}
		require.Zero(t, found, "max=%d: a case frames the projection but not the scope or the dependency", maxBytes)
	}
}
