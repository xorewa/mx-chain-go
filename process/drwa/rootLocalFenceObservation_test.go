package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Detached report fixture; not proof of a local native record, no keys or
// synthetic authority installed. The reader boundary is bound independently
// per actual consumer in its owning row.
type rootLocalObservationFixture struct {
	t    *testing.T
	read RootLocalEffectivityRead
	err  error
}

func (f *rootLocalObservationFixture) ReadVerifiedLocalRootEffectivity(shard uint32, lineage RootLineage) (RootLocalEffectivityRead, error) {
	f.t.Helper()
	require.Equal(f.t, f.read.Shard, shard)
	require.Equal(f.t, f.read.Read.Lineage, lineage)
	return f.read, f.err
}
func (f *rootLocalObservationFixture) IsInterfaceNil() bool { return f == nil }

func TestQualSP256LocalRootFenceObservation(t *testing.T) {
	for _, lineage := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
		for shard := uint32(0); shard < 3; shard++ {
			p := qualF3RootProgress(lineage, RootFenceDisseminating)
			f := &rootLocalObservationFixture{t: t, read: RootLocalEffectivityRead{Shard: shard, Read: RootEffectivityRead{Lineage: lineage, Current: p.Old, Kind: RootFenceProvenAbsent}}}
			require.NoError(t, VerifyLocalRootFence(f, shard, lineage, p.Old))
			for _, phase := range []RootFencePhase{RootFenceDisseminating, RootFenceTargetReadiness, RootFenceCurrentConvergence, RootFenceClearConvergence, RootFenceTerminal} {
				p = qualF3RootProgress(lineage, phase)
				f.read.Read = RootEffectivityRead{Lineage: lineage, Current: p.Current, Kind: RootFenceTransition, Transition: &p}
				f.read.LocalActive = true
				require.Error(t, VerifyLocalRootFence(f, shard, lineage, p.Current))
				if phase >= RootFenceClearConvergence {
					f.read.LocalActive = false
					require.NoError(t, VerifyLocalRootFence(f, shard, lineage, p.Current))
				}
			}
		}
	}
}

func TestQualSP256LocalRootFenceUnavailable(t *testing.T) {
	p := qualF3RootProgress(RootDrwaAuthAdmin, RootFenceTerminal)
	f := &rootLocalObservationFixture{t: t, read: RootLocalEffectivityRead{Shard: 0, Read: RootEffectivityRead{Lineage: p.Lineage, Current: p.Current}}}
	require.Error(t, VerifyLocalRootFence(nil, 0, p.Lineage, p.Current))
	require.Error(t, VerifyLocalRootFence(f, core.MetachainShardId, p.Lineage, p.Current))
	require.Error(t, VerifyLocalRootFence(f, 0, p.Lineage, p.Current))
	f.err = ErrRootEffectivity
	require.Error(t, VerifyLocalRootFence(f, 0, p.Lineage, p.Current))
	f.err = nil
	f.read.Read.Kind = RootFenceTransition
	require.Error(t, VerifyLocalRootFence(f, 0, p.Lineage, p.Current))
	f.read.Read.Kind = RootFenceProvenAbsent
	f.read.Read.Transition = &p
	require.Error(t, VerifyLocalRootFence(f, 0, p.Lineage, p.Current))
}
