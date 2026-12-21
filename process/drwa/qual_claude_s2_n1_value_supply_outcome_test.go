package drwa

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// N-1 (final review), the value/supply half (sweep S2, 19 Dec). The
// ExecuteOriginal defer of the native value owner (directHolderNativeOwner.go)
// maps a refusal sentinel to the public refusal (an ordinary failed
// transaction). On 3408cd83 it excluded only vm.ErrDRWAExecution, so a
// node-local cause carried under a sentinel - an unavailable validator set or
// a trie node missing from this node's storage - became the public refusal on
// this node while a node that can serve the read applies the original: a
// consensus split (entries 326 and 334; Architecture L3797-3799).
//
// Driven through the real ExecuteOriginal on the authenticated first-supply
// self-call original (the fixture of qual_claude_cov_directft_initialsupply_test.go):
// the first-supply resource owner answers a sentinel joined with each
// node-local cause. Expected: vm.ErrDRWAExecution, never
// ErrDRWADirectHolderRefused. Control: the bare sentinel stays the public
// refusal.
func TestQualClaudeS2N1SupplyNodeLocalCauseStopsTheNode(t *testing.T) {
	for _, sentinel := range []error{errSupplyAccounting, ErrCarrierUnderfunded, errSetupLocalState} {
		t.Run(sentinel.Error()+"/content_control", func(t *testing.T) {
			s := newClaudeDirectFTSupply(t)
			s.ingress.resErr = sentinel
			_, err := s.owner.ExecuteOriginal(s.w.tx, s.w.lease, s.input)
			require.ErrorIs(t, err, vm.ErrDRWADirectHolderRefused, "a content refusal stays the public refusal")
			require.ErrorIs(t, err, sentinel)
			require.False(t, errors.Is(err, vm.ErrDRWAExecution))
		})
		for name, cause := range claudeS1NodeLocalCauses() {
			if errors.Is(cause, vm.ErrDRWAExecution) {
				continue // already excluded before N-1
			}
			for label, combine := range map[string]func(error, error) error{
				"joined":  func(a, b error) error { return errors.Join(a, b) },
				"wrapped": func(a, b error) error { return fmt.Errorf("%w: %w", a, b) },
			} {
				t.Run(sentinel.Error()+"/"+name+"/"+label, func(t *testing.T) {
					s := newClaudeDirectFTSupply(t)
					s.ingress.resErr = combine(sentinel, cause)
					_, err := s.owner.ExecuteOriginal(s.w.tx, s.w.lease, s.input)
					require.ErrorIs(t, err, vm.ErrDRWAExecution, "a node-local cause stops this node")
					require.False(t, errors.Is(err, vm.ErrDRWADirectHolderRefused), "never the public refusal")
					require.ErrorIs(t, err, cause, "the cause is kept")
				})
			}
		}
	}
}
