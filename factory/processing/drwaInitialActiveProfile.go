package processing

import (
	"sync/atomic"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// initialProfileConstruction records the actual single-source binding. The
// exact-source census test seals the absent governance/codec/ACK mechanisms;
// they have no registration callers in this candidate. There are no dormant
// invalidation slots that a future producer could omit to call.
type initialProfileConstruction struct {
	invalidated atomic.Bool
	source      atomic.Pointer[drwaFinalityEvidence]
}

// A repeated binding invalidates the original source monotonically.
func (r *initialProfileConstruction) invalidate() {
	r.invalidated.Store(true)
}

func (r *initialProfileConstruction) permits() bool {
	return !r.invalidated.Load()
}

// initialProfilePermitted also observes the actual existing shard plane
// binding. Registration of the native INITIAL predicate itself is allowed;
// any other plane owner invalidates this restricted profile reader.
func (pcf *processComponentsFactory) initialProfilePermitted() bool {
	return pcf != nil && pcf.drwaInitialProfileConstruction.permits() &&
		(pcf.drwaHolderDecisionAdmission == nil || !pcf.drwaHolderDecisionAdmission.HasNonInitialPlaneOwner())
}

// bindInitialProfileReader is the sole factory installation of the original
// read-only supplier. A different or repeated binding cannot replace it.
// The live invalidation check is retained across the read, not a startup
// Boolean that could outlive an installed change mechanism.
func (pcf *processComponentsFactory) bindInitialProfileReader(source *drwaFinalityEvidence,
	read func(*drwa.HeaderTimeContext) ([32]byte, error)) {
	if pcf == nil || source == nil || read == nil || !pcf.initialProfilePermitted() {
		return
	}
	registry := &pcf.drwaInitialProfileConstruction
	if !registry.source.CompareAndSwap(nil, source) {
		registry.invalidate()
		return
	}
	source.initialActiveProfile = read
	source.initialProfilePermitted = func() bool {
		return registry.source.Load() == source && pcf.initialProfilePermitted()
	}
}

// ReadVerifiedActiveProfileDigestAt delegates only to the original native
// importer's authenticated INITIAL proof. Unavailable construction or
// history evidence and any subsequent invalidation are refusals.
func (e *drwaFinalityEvidence) ReadVerifiedActiveProfileDigestAt(header *drwa.HeaderTimeContext) ([32]byte, error) {
	if e == nil || e.initialActiveProfile == nil || e.initialProfilePermitted == nil || !e.initialProfilePermitted() {
		return [32]byte{}, drwa.ErrFinalityImport
	}
	digest, err := e.initialActiveProfile(header)
	if err != nil {
		return [32]byte{}, err
	}
	if !e.initialProfilePermitted() {
		return [32]byte{}, drwa.ErrFinalityImport
	}
	return digest, nil
}

var _ drwa.NativeActiveProfileCommitmentSource = (*drwaFinalityEvidence)(nil)
