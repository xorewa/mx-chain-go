package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
)

// nativeDirectPositionBoundsOwner is the independent selected value-resource
// owner. No bound can be inferred from the initialization codec, amount
// width or the number of legs present in an original.
type nativeDirectPositionBoundsOwner interface {
	DirectPositionBounds(*HeaderTimeContext, HolderAppliedPlaneBinding) (int, int, *core.TrieNodeVersion, error)
	IsInterfaceNil() bool
}

// nativeDirectPositionProfileBounds binds the independently verified active
// profile to the already authenticated local holder plane. A configured
// genesis profile alone is never a position-resource selection.
type nativeDirectPositionProfileBounds struct {
	setup  *SetupShard
	params *ActiveProfileParams
}

func (b *nativeDirectPositionProfileBounds) IsInterfaceNil() bool { return b == nil }

func (b *nativeDirectPositionProfileBounds) DirectPositionBounds(header *HeaderTimeContext,
	selected HolderAppliedPlaneBinding) (int, int, *core.TrieNodeVersion, error) {
	if b == nil || b.setup == nil || b.setup.codec == nil || b.setup.codec.hasher == nil ||
		b.setup.args.Coordinator == nil || b.setup.source == nil || b.params == nil || header == nil ||
		len(selected.Token) == 0 || len(selected.CEBHash) != b.setup.codec.hasher.Size() ||
		selected.Shard != b.setup.args.Coordinator.SelfId() {
		return 0, 0, nil, errDirectHolderRoute
	}
	current, err := b.setup.source.EvaluatedHeaderTimeContext()
	if err != nil || current != header {
		return 0, 0, nil, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	value, err := b.params.P1PositionBounds()
	if err != nil {
		return 0, 0, nil, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	if value.MaxLegs <= 0 || value.MaxKeys <= 0 {
		return 0, 0, nil, errDirectHolderRoute
	}
	version := value.LeafVersion
	if !validWriteLeafVersion(&version) {
		return 0, 0, nil, errDirectHolderRoute
	}
	current, err = b.setup.source.EvaluatedHeaderTimeContext()
	if err != nil || current != header {
		return 0, 0, nil, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	return value.MaxLegs, value.MaxKeys, &version, nil
}

// nativeDirectPositionContext is the actual classified local continuing-state
// reader, distinct from the readiness-only zero-state host. Missing selected
// value resources still deny an original; this reader supplies no authority.
type nativeDirectPositionContext struct {
	setup  *SetupShard
	holder *HolderDecisionAdmission
	bounds nativeDirectPositionBoundsOwner
}

var _ directHolderExecutionContext = (*nativeDirectPositionContext)(nil)

// NewNativeDirectPositionContext attaches the original classified local
// owners. The independent P4 position-resource owner is not installed by
// this construction; no defaults or ordinary-token changes are made.
func NewNativeDirectPositionContext(setup *SetupShard, holder *HolderDecisionAdmission) (*nativeDirectPositionContext, error) {
	if setup == nil || holder == nil || setup.codec == nil || setup.records == nil ||
		holder.args.Setup != setup || holder.args.Accounts != setup.args.Accounts ||
		holder.args.Dependencies != setup.args.Dependencies ||
		holder.args.Coordinator.SelfId() != setup.args.Coordinator.SelfId() {
		return nil, errSetupLocalState
	}
	return &nativeDirectPositionContext{setup: setup, holder: holder}, nil
}

func (r *nativeDirectPositionContext) IsInterfaceNil() bool { return r == nil }

func (r *nativeDirectPositionContext) CurrentDirectPositionBinding(header *HeaderTimeContext, token []byte) (positionTransferBinding, error) {
	return r.currentDirectPositionBinding(header, token, true)
}

// CurrentDirectRefundPositionBinding retains the same canonical CEB,
// initialization and selected position bounds. A truthful already-debited
// refund cannot be vetoed by a later non-Active plane or holder restriction.
func (r *nativeDirectPositionContext) CurrentDirectRefundPositionBinding(header *HeaderTimeContext, token []byte) (positionTransferBinding, error) {
	return r.currentDirectPositionBinding(header, token, false)
}

func (r *nativeDirectPositionContext) currentDirectPositionBinding(header *HeaderTimeContext, token []byte,
	requireActive bool) (positionTransferBinding, error) {
	var none positionTransferBinding
	if r == nil || header == nil || r.setup == nil || r.holder == nil {
		return none, errDirectHolderRoute
	}
	in := r.holder.inputs()
	if in.nativeCurrent == nil || in.finality == nil || in.finality.holderPrior == nil {
		return none, errDirectHolderRoute
	}
	// The current pointer is owned by the classified dependency reader;
	// the subsequent native plane verification authenticates that CEB.
	dependencies := r.setup.args.Dependencies
	epoch, hash, err := currentNativeValueBindingFromDependencies(dependencies.current, token)
	if err != nil {
		return none, err
	}
	current, dependency, err := dependencies.verifiedCurrentEpoch(token, epoch)
	if err != nil || !bytes.Equal(current.hash, hash) {
		return none, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	ceb, err := decodeCEB(r.setup.codec, current.body)
	if err != nil || !bytes.Equal(ceb.token, token) || ceb.epoch != epoch ||
		ceb.tokenType != uint32(core.Fungible) || !bytes.Equal(ceb.closurePlan, []byte("preserve-and-close")) {
		return none, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	plane, err := r.holder.verifyNativeHolderPlane(in, header, token, epoch, hash, dependency, current)
	if err != nil || requireActive && plane.ActivationState != "Active" {
		return none, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	if check.IfNil(r.bounds) {
		return none, errDirectHolderRoute
	}
	legs, keys, version, err := r.bounds.DirectPositionBounds(header, plane.clone())
	if err != nil || legs <= 0 || keys <= 0 || version == nil {
		return none, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	if err = r.holder.recheckNativeHolderBinding(in, header, plane, current); err != nil {
		return none, err
	}
	return cloneDirectBinding(positionTransferBinding{token: bytes.Clone(token), epoch: epoch, cebHash: bytes.Clone(hash),
		maxLegs: legs, maxKeys: keys, leafVersion: version}), nil
}

func (r *nativeDirectPositionContext) VerifyLocalSetupState(header *HeaderTimeContext, view lifecycleReadView, supply, positions []byte) error {
	return r.verifyLocalSetupState(header, view, supply, positions, true)
}

func (r *nativeDirectPositionContext) VerifyLocalRefundPositionState(header *HeaderTimeContext,
	view lifecycleReadView, supply, positions []byte) error {
	return r.verifyLocalSetupState(header, view, supply, positions, false)
}

func (r *nativeDirectPositionContext) verifyLocalSetupState(header *HeaderTimeContext, view lifecycleReadView,
	supply, positions []byte, requireActive bool) error {
	if r == nil || header == nil || r.setup == nil || r.holder == nil ||
		requireActive && (view.activation != "Active" || view.lifecycle != "OPEN") {
		return errSetupLocalState
	}
	in := r.holder.inputs()
	if in.nativeCurrent == nil || in.finality == nil || in.finality.holderPrior == nil {
		return errSetupLocalState
	}
	current, dependency, err := r.setup.args.Dependencies.verifiedCurrentEpoch(view.token, view.cebEpoch)
	if err != nil || !bytes.Equal(current.hash, view.cebHash) {
		return keepNodeLocalFault(err, errSetupLocalState)
	}
	plane, err := r.holder.verifyNativeHolderPlane(in, header, view.token, view.cebEpoch, view.cebHash, dependency, current)
	if err != nil || plane.ActivationState != view.activation {
		return keepNodeLocalFault(err, errSetupLocalState)
	}
	// The actual retained initialization marker commits the original
	// initialized records. Continuing values are never compared to zero.
	if err = r.setup.VerifySetupReadiness(view.token, view.cebEpoch); err != nil {
		return err
	}
	if _, err = readNativeRetainedSetupState(header, r.setup, in.finality.holderPrior, view, plane); err != nil {
		return err
	}
	// The original current-journal reader independently obtains and
	// rechecks these live records around this read-only observation.
	if err = attestedLocalState(r.setup.records, view, r.setup.args.Coordinator.SelfId(), supply, positions); err != nil {
		return err
	}
	return r.holder.recheckNativeHolderBinding(in, header, plane, current)
}
