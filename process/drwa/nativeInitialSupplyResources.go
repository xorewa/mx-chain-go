package drwa

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
)

// initialSupplyResourceProfile is the selected SP2-64 parameter artifact's
// first FT SETUP shape only. The profile producer must bind these values to
// its exact digest; no value is inferred from the regular mint tariff.
// One bounded public shape charges its full work even for shorter arguments.
type initialSupplyResourceProfile struct {
	digest    [32]byte
	resources nativeInitialSupplyResources
}

// The independent current-profile source belongs to the native profile
// effectivity owner. This is the same read contract as SP2-64's receiver,
// not an assertion of effectivity by the configured profile itself.
type initialSupplyActiveProfileSource interface {
	ReadVerifiedActiveProfileDigestAt(*HeaderTimeContext) ([32]byte, error)
	IsInterfaceNil() bool
}

type classifiedInitialSupplyResources struct {
	setup   *SetupShard
	profile initialSupplyResourceProfile
	current initialSupplyActiveProfileSource
}

var _ nativeInitialSupplyResourceOwner = (*classifiedInitialSupplyResources)(nil)

func (r *classifiedInitialSupplyResources) IsInterfaceNil() bool { return r == nil }

// newClassifiedInitialSupplyResources constructs the detached resource owner
// for the exact classified ingress. It deliberately does not attach it.
// The selected artifact and independent current source must both be supplied
// by their owning rows. No factory default or automatic attachment is
// installed under the entry-204 hold.
func (r *nativeFirstSupplyIngress) newClassifiedInitialSupplyResources(profile initialSupplyResourceProfile, current initialSupplyActiveProfileSource) (*classifiedInitialSupplyResources, error) {
	if r == nil || !r.belongsTo(r.setup) || !check.IfNil(r.resources) ||
		check.IfNil(current) || profile.digest == ([32]byte{}) {
		return nil, errSupplyAccounting
	}
	limits := profile.resources.limits
	if _, err := boundedInitialSupplyCodec(r.setup.codec, limits); err != nil {
		return nil, err
	}
	if limits.recordBytes > r.setup.codec.maxBytes || limits.amountBytes > r.setup.args.AmountBytes {
		return nil, errSupplyAccounting
	}
	if profile.resources.gateGas == 0 {
		return nil, ErrCarrierUnderfunded
	}
	return &classifiedInitialSupplyResources{setup: r.setup, profile: profile, current: current}, nil
}

// verifyInitialSupplyResourceLocus checks the exact currently evaluated
// native shard context. It holds no lease across the independent reader;
// the caller rechecks after that reader returns.
func verifyInitialSupplyResourceLocus(setup *SetupShard, header *HeaderTimeContext) error {
	if setup == nil || header == nil || check.IfNil(setup.source) ||
		setup.source.GetAccountsAdapter() != setup.args.Accounts {
		return errSupplyAccounting
	}
	current, err := setup.source.EvaluatedHeaderTimeContext()
	if err != nil || current != header {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	shard, _, _, _, err := header.ExecutionCoordinates()
	if err != nil || shard != setup.args.Coordinator.SelfId() {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	return nil
}

func (r *classifiedInitialSupplyResources) InitialSupplyResources(header *HeaderTimeContext,
	auth *nativeValidation.NativeOriginalSourceAuthorization, lengths [2]int) (nativeInitialSupplyResources, error) {
	if r == nil || auth == nil {
		return nativeInitialSupplyResources{}, errSupplyAccounting
	}
	if err := verifyInitialSupplyResourceLocus(r.setup, header); err != nil {
		return nativeInitialSupplyResources{}, err
	}
	// Both frames are bounded by the existing physical codec. Use subtraction
	// for the aggregate public shape check; no integer sum can wrap.
	limits := r.profile.resources.limits
	if lengths[0] <= 0 || lengths[1] <= 0 ||
		lengths[0] > limits.recordBytes || lengths[1] > limits.recordBytes ||
		lengths[0] > limits.argumentBytes || lengths[1] > limits.argumentBytes-lengths[0] {
		return nativeInitialSupplyResources{}, errSupplyAccounting
	}
	digest, err := r.current.ReadVerifiedActiveProfileDigestAt(header)
	if err != nil {
		return nativeInitialSupplyResources{}, keepNodeLocalFault(err, errSupplyAccounting)
	}
	if digest != r.profile.digest {
		return nativeInitialSupplyResources{}, errSupplyAccounting
	}
	if err = verifyInitialSupplyResourceLocus(r.setup, header); err != nil {
		return nativeInitialSupplyResources{}, err
	}
	// Resource data are not proof of the original, policy, or certificate.
	// The existing native original consumer checks all of those separately.
	return r.profile.resources, nil
}
