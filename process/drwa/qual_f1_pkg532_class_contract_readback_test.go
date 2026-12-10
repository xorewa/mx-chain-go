package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/stretchr/testify/require"
)

// This scoped supplier observes the actual request at the class-service seam.
// Keep the shared arm fixture unchanged.
type f1Pkg532EnvelopeSupplier struct {
	*sp253ArmHost
	expected []byte
	requests [][]byte
}

func (h *f1Pkg532EnvelopeSupplier) AdministrativeTransferLifetime(envelope []byte) (projectionLifetimeBounds, *HeaderMilliseconds, error) {
	h.requests = append(h.requests, bytes.Clone(envelope))
	if !bytes.Equal(h.expected, envelope) {
		return projectionLifetimeBounds{}, nil, errAdministrativeTransfer
	}
	return h.sp253ArmHost.AdministrativeTransferLifetime(envelope)
}

// The class labels and lifetime are test-scoped inputs to the existing private
// resolver. This does not appoint an authority, select a recovery circumstance,
// allocate funding or admit a programme or a value effect.
func TestQualF1Pkg532FrozenClassContractReadback(t *testing.T) {
	for _, class := range []string{"HOLDER_RECOVERY", "REDEMPTION", "EXTERNAL_ORDER", "PROGRAM_WIND_DOWN"} {
		t.Run(class, func(t *testing.T) {
			f := qualGovernedActionNew(t)
			envelope := []byte("detached-synthetic-class-envelope")
			f.h.envelope = bytes.Clone(envelope)
			earlier := HeaderMilliseconds(6)
			classOwner := &sp253ArmHost{qualGovernedActionHost: f.h,
				binding: administrativeTransferBinding{source: sp253Address(1), destination: sp253Address(2),
					shard: 1, purpose: "synthetic-contract-only", authorizationClass: class},
				bounds: projectionLifetimeBounds{networkMax: 20, classMin: 5, classMax: 7}, earlier: &earlier}
			supplier := &f1Pkg532EnvelopeSupplier{sp253ArmHost: classOwner, expected: bytes.Clone(envelope)}
			meta, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
			require.NoError(t, err)
			host, err := newAdministrativeTransferMetaHost(&sp253AdmittingHost{qualGovernedActionHost: f.h}, supplier, classOwner, meta)
			require.NoError(t, err)

			want := administrativeTransferBinding{source: sp253Address(1), destination: sp253Address(2),
				shard: 1, purpose: "synthetic-contract-only", authorizationClass: class}
			got, err := host.FrozenAdministrativeTransfer(envelope)
			require.NoError(t, err)
			require.Equal(t, want, got)
			bounds, limit, err := host.AdministrativeTransferLifetime(envelope)
			require.NoError(t, err)
			require.Equal(t, projectionLifetimeBounds{networkMax: 20, classMin: 5, classMax: 7}, bounds)
			require.NotNil(t, limit)
			require.Equal(t, HeaderMilliseconds(6), *limit)
			require.Equal(t, [][]byte{envelope}, supplier.requests)

			before, journal := qualSP224State(t, f.s)
			mismatch := []byte("different-detached-synthetic-class-envelope")
			refusedBounds, refusedLimit, err := host.AdministrativeTransferLifetime(mismatch)
			require.ErrorIs(t, err, errAdministrativeTransfer)
			require.Equal(t, projectionLifetimeBounds{}, refusedBounds)
			require.Nil(t, refusedLimit)
			require.Equal(t, [][]byte{envelope, mismatch}, supplier.requests)
			after, afterJournal := qualSP224State(t, f.s)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)

			got.source[0] ^= 1
			got.destination[0] ^= 1
			*limit = 0
			again, err := host.FrozenAdministrativeTransfer(envelope)
			require.NoError(t, err)
			require.Equal(t, want, again)
			bounds, limit, err = host.AdministrativeTransferLifetime(envelope)
			require.NoError(t, err)
			require.Equal(t, projectionLifetimeBounds{networkMax: 20, classMin: 5, classMax: 7}, bounds)
			require.Equal(t, HeaderMilliseconds(6), *limit)
			require.Equal(t, [][]byte{envelope, mismatch, envelope}, supplier.requests)
			require.Equal(t, []byte("detached-synthetic-class-envelope"), envelope)
			require.Zero(t, classOwner.emits)
			require.Zero(t, classOwner.finalizes)
			require.Zero(t, host.governedActionAdmissionHost.(*sp253AdmittingHost).admitted)
		})
	}
}
