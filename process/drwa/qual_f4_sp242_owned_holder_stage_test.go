package drwa

import (
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Conditional component join: a real local store and original journal; test
// authority/route/host only. No positive native transaction admission is
// inferred from the test host.
func TestQualF4SP242OwnedHolderStage(t *testing.T) {
	for _, mode := range []string{"positive", "wrong-epoch", "wrong-host", "outer-refusal", "invalid-origin", "invalid-class"} {
		t.Run(mode, func(t *testing.T) {
			w := sp241SNew(t, "burn-and-retire", "OPEN")
			request := w.request(1)
			origin := []byte("fixture original destination")
			key, err := HolderDecisionKey(request.Class, request.Token, request.Holder)
			require.NoError(t, err)
			candidate := pendingFinalCandidate{key: key, version: request.Version, body: request.Body, origin: origin}
			encoded, err := w.a.heads.encode(candidate)
			require.NoError(t, err)
			host := &pendingFinalTestHost{expected: map[string]bool{string(encoded): mode != "wrong-host"}}
			switch mode {
			case "wrong-epoch":
				request.CEBEpoch++
			case "invalid-origin":
				origin = nil
			case "invalid-class":
				request.Class = "fixture invalid class"
			}
			owner, err := NewRollbackContainment(w.n.store)
			require.NoError(t, err)
			root, journal := w.n.root(), w.n.store.JournalLen()
			pk, err := w.a.heads.key("pending", key)
			require.NoError(t, err)
			var output *vmcommon.VMOutput
			err = owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				var stageErr error
				output, stageErr = stageOwnedHolderDecision(op, w.a, host, request, origin)
				if stageErr != nil {
					return nil, stageErr
				}
				if mode == "outer-refusal" {
					return nil, errors.New("fixture outer refusal")
				}
				return []*vmcommon.VMOutput{output}, nil
			})
			if mode != "positive" {
				require.Error(t, err)
				require.Equal(t, root, w.n.root())
				require.Equal(t, journal, w.n.store.JournalLen())
				require.Empty(t, w.n.value(pk))
				return
			}
			require.NoError(t, err)
			require.NotNil(t, output)
			require.Equal(t, vmcommon.Ok, output.ReturnCode)
			require.Equal(t, encoded, w.n.value(pk))
			_, final, err := w.a.heads.final(key)
			require.NoError(t, err)
			require.Empty(t, final, "pending is not a canonical decision")
			_, _, err = owner.Commit()
			require.NoError(t, err)
			// A competing candidate for the same logical holder/class key
			// cannot replace the first pending record before promotion.
			request.Body = []byte("fixture competing decision")
			candidate.body = request.Body
			replacement, err := w.a.heads.encode(candidate)
			require.NoError(t, err)
			host.expected[string(replacement)] = true
			owner, err = NewRollbackContainment(w.n.store)
			require.NoError(t, err)
			root, journal = w.n.root(), w.n.store.JournalLen()
			err = owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				out, e := stageOwnedHolderDecision(op, w.a, host, request, origin)
				return []*vmcommon.VMOutput{out}, e
			})
			require.Error(t, err)
			require.Equal(t, root, w.n.root())
			require.Equal(t, journal, w.n.store.JournalLen())
			require.Equal(t, encoded, w.n.value(pk))
		})
	}
	w := sp241SNew(t, "burn-and-retire", "OPEN")
	view, err := stageOwnedHolderDecision(nil, w.a, &pendingFinalTestHost{}, w.request(1), []byte("fixture"))
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Nil(t, view)
}
