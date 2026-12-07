package drwa

import (
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
)

// RootLocalEffectivityRead is a verified observation at a single execution
// locus, not a wire record. For absence the owner proves current local state,
// including current root material. For a clear transition it also establishes
// the authenticated local clear for that exact retained transition.
type RootLocalEffectivityRead struct {
	Shard       uint32
	Read        RootEffectivityRead
	LocalActive bool
}

// RootLocalEffectivityReader owns the exact evaluated execution-shard state
// and authenticates the current lineage, root material and fence. A missing
// record or unverified history is not a proof of absence. The supplied
// expected reference must originate in the consumer's exact required
// certificate set, not in an arbitrary user-selected root. No reader is
// registered by this component.
type RootLocalEffectivityReader interface {
	ReadVerifiedLocalRootEffectivity(shard uint32, lineage RootLineage) (RootLocalEffectivityRead, error)
	IsInterfaceNil() bool
}

// VerifyLocalRootFence checks the root portion of one required certificate
// at its local locus (A1405–1442). Unlike the separate initial-OPEN check,
// an authenticated local clear can be observed while clear ACKs converge.
// A lagging active fence remains blocking. Before dissemination, the
// predecessor remains formally current; no instantaneous revocation is
// claimed. Plane, certificate, class and every other guard are independent;
// this function is not operation authorization or a FAIL_SAFE exception.
func VerifyLocalRootFence(reader RootLocalEffectivityReader, shard uint32,
	lineage RootLineage, expected RootAuthorityVersion) error {
	if check.IfNil(reader) || shard == core.MetachainShardId || !lineage.valid() || !expected.valid() {
		return ErrRootEffectivity
	}
	snapshot, err := reader.ReadVerifiedLocalRootEffectivity(shard, lineage)
	if err != nil {
		return err
	}
	r := snapshot.Read
	if snapshot.Shard != shard || r.Lineage != lineage || snapshot.LocalActive ||
		!r.Current.equal(expected) {
		return ErrRootEffectivity
	}
	switch r.Kind {
	case RootFenceProvenAbsent:
		if r.Transition != nil {
			return ErrRootEffectivity
		}
	case RootFenceTransition:
		p := r.Transition
		if p == nil || p.Lineage != lineage || shard >= p.Shards || !p.Current.equal(r.Current) ||
			p.Phase < RootFenceClearConvergence || p.Validate() != nil {
			return ErrRootEffectivity
		}
	default:
		return ErrRootEffectivity
	}
	return nil
}
