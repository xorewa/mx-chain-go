package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Lane T coverage (Contract §6), taken with Lane E's agreement:
// registrationNativeLease.check (registrationCandidate.go L881–912) and
// registrationNativeLease.VerifyTransaction (L914–937) on 11a2f259ab.
//
// Expected behaviour, fixed first from the lease's own contract (the comments
// of TestQualClosingLeaseVerifiesOnlyItsOriginalTransaction and L921–933):
//   - the lease is worth nothing under any header evaluation other than the one
//     it was opened under: ErrInactiveHeaderTime;
//   - the original must re-encode to exactly the bytes the lease froze; if the
//     configured marshaller cannot encode it, that error is returned and the
//     original is not verified;
//   - for a sender on the lease's own shard the sender account must be exactly
//     the original's sender; a missing or different account is refused with
//     vm.ErrDRWAExecution, the exact one is verified once.
// Every refusal also fails the owning operation (ExecutionFailed).

func lanetCovLeaseRefusal(t *testing.T, label string, disturb func(w *closingLeaseWorld, l *registrationNativeLease) error) error {
	t.Helper()
	w := newClosingLeaseWorld(t, "")
	var refusal error
	entered, code, outer := w.open(func(l *registrationNativeLease) error {
		refusal = disturb(w, l)
		return refusal
	})
	require.True(t, entered, label)
	require.Error(t, refusal, label)
	require.Error(t, outer, label)
	require.Equal(t, vmcommon.ExecutionFailed, code, label)
	return refusal
}

func TestQualLanetCovLeaseCheckGuards(t *testing.T) {
	t.Run("a lease under another header evaluation", func(t *testing.T) {
		refusal := lanetCovLeaseRefusal(t, "another evaluation", func(w *closingLeaseWorld, l *registrationNativeLease) error {
			other := *l.context // the same values, but not the evaluation the lease was opened under
			l.context = &other
			return l.VerifyTransaction(w.tx, w.store, nil, w.target(t))
		})
		require.ErrorIs(t, refusal, ErrInactiveHeaderTime)
	})
	t.Run("an original the configured marshaller cannot encode", func(t *testing.T) {
		encodeErr := errors.New("lanet-cov: encoder unavailable")
		var lease *registrationNativeLease
		refusal := lanetCovLeaseRefusal(t, "encoder failure", func(w *closingLeaseWorld, l *registrationNativeLease) error {
			lease = l
			l.source.ProtoMarshalizer = &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) { return nil, encodeErr }}
			return l.VerifyTransaction(w.tx, w.store, nil, w.target(t))
		})
		require.ErrorIs(t, refusal, encodeErr)
		require.False(t, lease.verified, "an original that cannot be re-encoded is not verified")
	})
}

func TestQualLanetCovLeaseLocalSender(t *testing.T) {
	// Place the original's sender on the lease's own shard through the lease's
	// coordinator, which is what decides locality (L924).
	local := func(l *registrationNativeLease) {
		coordinator := l.source.Coordinator
		l.source.Coordinator = &lanetCovSameShard{self: coordinator.SelfId()}
	}
	t.Run("no sender account for a local sender", func(t *testing.T) {
		refusal := lanetCovLeaseRefusal(t, "no sender", func(w *closingLeaseWorld, l *registrationNativeLease) error {
			local(l)
			return l.VerifyTransaction(w.tx, w.store, nil, w.target(t))
		})
		require.ErrorIs(t, refusal, vm.ErrDRWAExecution)
	})
	t.Run("another sender account for a local sender", func(t *testing.T) {
		refusal := lanetCovLeaseRefusal(t, "other sender", func(w *closingLeaseWorld, l *registrationNativeLease) error {
			local(l)
			other, err := w.store.LoadAccount(bytes.Repeat([]byte{9}, 32))
			require.NoError(t, err)
			return l.VerifyTransaction(w.tx, w.store, other.(state.UserAccountHandler), w.target(t))
		})
		require.ErrorIs(t, refusal, vm.ErrDRWAExecution)
	})
	t.Run("the exact sender account for a local sender is verified once", func(t *testing.T) {
		w := newClosingLeaseWorld(t, "")
		entered, code, err := w.open(func(l *registrationNativeLease) error {
			local(l)
			sender, e := w.store.LoadAccount(w.tx.SndAddr)
			require.NoError(t, e)
			if e = l.VerifyTransaction(w.tx, w.store, sender.(state.UserAccountHandler), w.target(t)); e != nil {
				return e
			}
			require.True(t, l.verified)
			return nil
		})
		require.True(t, entered)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
	})
}

// lanetCovSameShard places every address on one shard.
type lanetCovSameShard struct{ self uint32 }

func (s *lanetCovSameShard) NumberOfShards() uint32                            { return 1 }
func (s *lanetCovSameShard) ComputeId(_ []byte) uint32                         { return s.self }
func (s *lanetCovSameShard) SelfId() uint32                                    { return s.self }
func (s *lanetCovSameShard) SameShard(_, _ []byte) bool                        { return true }
func (s *lanetCovSameShard) CommunicationIdentifier(destShardID uint32) string { return "" }
func (s *lanetCovSameShard) IsInterfaceNil() bool                              { return s == nil }
