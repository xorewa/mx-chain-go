package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"
)

// The result-account reader's sources refuse a read without the hash they
// are bound to (DEFECTS item 48's two sources, and the absence entry), each
// against its control on the same witness:
//   - the witness source (fromWitness) without the committed header hash,
//     reached through PrivilegedConsentCandidate.ReadEvidence, which hands
//     its committedH to the source unchecked;
//   - the authenticated source (fromAuthenticated) without the executed
//     header's hash;
//   - readAbsent without the committed header hash.
//
// Each refusal is ErrInvalidAccountWitness.
func TestQualSP280ReaderSourcesRefuseAReadWithoutTheirHash(t *testing.T) {
	// The witness source, through the consent evidence entry.
	ctx := qualConsentContext(t)
	c, owner := qualConsentInstall(t, ctx, 0)
	s := qualConsentScope()
	qualConsentProcess(t, ctx, qualConsentData(s), nil)
	_, _, err := owner.Commit()
	require.NoError(t, err)
	h, w, budget := qualConsentWitness(t, ctx, 0)
	r := qualConsentReader(t, ctx)
	require.NoError(t, c.ReadEvidence(r, h, 1, s, w, budget), "control")
	err = c.ReadEvidence(r, nil, 1, s, w, budget)
	require.ErrorIs(t, err, ErrInvalidAccountWitness, "no committed header hash")

	// The authenticated source and the absence entry, on the native fixture.
	f := qualAbsenceFixture(t, false)
	reader, _ := qualAbsenceReader(t, false, false, f.w)
	carrying, executed := &block.HeaderV3{}, &block.HeaderV3{}
	require.NoError(t, f.args.Marshaller.Unmarshal(carrying, f.w.Header))
	require.NoError(t, f.args.Marshaller.Unmarshal(executed, f.w.ExecutedHeader))
	executedHash := f.args.Hasher.Compute(string(f.w.ExecutedHeader))
	root, view, err := reader.fromAuthenticated(1, carrying, executed, executedHash)(f.w)
	require.NoError(t, err, "control")
	require.Equal(t, carrying.ExecutionResults[0].BaseExecutionResult.RootHash, root)
	require.Same(t, executed, view)
	_, _, err = reader.fromAuthenticated(1, carrying, executed, nil)(f.w)
	require.ErrorIs(t, err, ErrInvalidAccountWitness, "no executed header hash")

	missing := []byte("fixture/missing-item")
	require.NoError(t, reader.readAbsent(f.anchor, 1, f.address, missing, f.w, f.budget), "control: absent")
	require.ErrorIs(t, reader.readAbsent(nil, 1, f.address, missing, f.w, f.budget), ErrInvalidAccountWitness, "no committed header hash")
}
