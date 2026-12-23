package drwa

import (
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/vm"
)

// ActiveProfileCommitmentReader is the active-state owner's verified current
// network profile identity at the evaluation locus. It must use the same
// evaluated native state as the consuming operation and refuse unavailable
// effectivity. The genesis-only minimum profile is not this current pointer.
type ActiveProfileCommitmentReader interface {
	ReadVerifiedActiveProfileDigest() ([32]byte, error)
	IsInterfaceNil() bool
}

// ActiveProfileParams resolves only content of the configured immutable
// profile that the independent native effectivity owner currently identifies.
// A controlled profile replacement must rebind the admitted configuration;
// an old resolver never silently supplies the predecessor's values.
type ActiveProfileParams struct {
	artifact *config.DRWAProfileParams
	current  ActiveProfileCommitmentReader
}

// The later selected-governed-action receiver is not on this base-layer head.
var _ interface {
	MinTimelockForActionClass(string) (HeaderMilliseconds, error)
	IsInterfaceNil() bool
} = (*ActiveProfileParams)(nil)

// NewActiveProfileParams binds the effective pinned startup profile data to
// the independent runtime effectivity owner. It does not install a DRWA
// operation, appoint authority or select an active profile.
func NewActiveProfileParams(input config.DRWAMinimumGenesis, params *config.DRWAProfileParams, current ActiveProfileCommitmentReader) (*ActiveProfileParams, error) {
	if check.IfNil(current) || !params.MatchesProfileDigest(input.ProfileDigest) {
		return nil, config.ErrDRWAProfileParams
	}
	return &ActiveProfileParams{artifact: params, current: current}, nil
}

// ConfiguredActiveProfileParams receives the startup declaration actually
// passed by the processing factory to the native MetaControlInitial owner.
// The current-profile producer must be supplied by the owning runtime.
func (f *FinalityImport) ConfiguredActiveProfileParams(current ActiveProfileCommitmentReader) (*ActiveProfileParams, error) {
	if f == nil || f.args.MetaControlInitial == nil {
		return nil, config.ErrDRWAProfileParams
	}
	return NewActiveProfileParams(f.args.MetaControlInitial.Minimum, f.args.MetaControlInitial.ProfileParams, current)
}

func (p *ActiveProfileParams) IsInterfaceNil() bool { return p == nil }

func (p *ActiveProfileParams) activeArtifact() (*config.DRWAProfileParams, error) {
	if p == nil || check.IfNil(p.current) {
		return nil, config.ErrDRWAProfileParams
	}
	digest, err := p.current.ReadVerifiedActiveProfileDigest()
	if err != nil {
		return nil, keepNodeLocalFault(err, config.ErrDRWAProfileParams)
	}
	if !p.artifact.MatchesProfileDigest(digest) {
		return nil, config.ErrDRWAProfileParams
	}
	return p.artifact, nil
}

// MinTimelockForActionClass implements the R38 receiving interface.
func (p *ActiveProfileParams) MinTimelockForActionClass(class string) (HeaderMilliseconds, error) {
	artifact, err := p.activeArtifact()
	if err != nil {
		return 0, err
	}
	value, ok := artifact.MinTimelockMS(class)
	if !ok {
		return 0, config.ErrDRWAProfileParams
	}
	return HeaderMilliseconds(value), nil
}

// MaxLifetimeForActionClass resolves a separately selected finite maximum.
// A minimum is not a maximum or a substitute for the class host's checks.
func (p *ActiveProfileParams) MaxLifetimeForActionClass(class string) (HeaderMilliseconds, error) {
	artifact, err := p.activeArtifact()
	if err != nil {
		return 0, err
	}
	value, ok := artifact.MaxLifetimeMS(class)
	if !ok {
		return 0, config.ErrDRWAProfileParams
	}
	return HeaderMilliseconds(value), nil
}

// MaxShardActionProjectionLifetime resolves the F06 network ceiling from the
// exact currently effective pinned profile. A missing or superseded profile
// refuses; this read never supplies a lifetime to a class owner by default.
func (p *ActiveProfileParams) MaxShardActionProjectionLifetime() (HeaderMilliseconds, error) {
	artifact, err := p.activeArtifact()
	if err != nil {
		return 0, err
	}
	value, ok := artifact.MaxShardActionProjectionLifetimeMS()
	if !ok {
		return 0, config.ErrDRWAProfileParams
	}
	return HeaderMilliseconds(value), nil
}

// HolderWriterP2C01Bounds exposes only the initial synthetic P2/C01 shape.
// Its receiver must independently establish that exact scope.
func (p *ActiveProfileParams) HolderWriterP2C01Bounds() (config.DRWAHolderWriterP2C01Bounds, error) {
	artifact, err := p.activeArtifact()
	if err != nil {
		return config.DRWAHolderWriterP2C01Bounds{}, err
	}
	value, ok := artifact.HolderWriterP2C01()
	if !ok {
		return config.DRWAHolderWriterP2C01Bounds{}, config.ErrDRWAProfileParams
	}
	return value, nil
}

// NativeActiveProfileCommitmentSource belongs to the original finality/
// retention source (SP2-58). A successful answer must establish the active
// profile of the exact evaluated native state, including the effective
// release and retained control lineage, not the configured genesis pin.
// This is a read-only receiver contract; no operation or profile update
// is installed by it.
type NativeActiveProfileCommitmentSource interface {
	FinalityEvidenceSource
	ReadVerifiedActiveProfileDigestAt(*HeaderTimeContext) ([32]byte, error)
}

type nativeActiveProfileCommitment struct {
	owner    *FinalityImport
	time     HeaderTimeSource
	expected *HeaderTimeContext
}

func (p *nativeActiveProfileCommitment) IsInterfaceNil() bool { return p == nil }

func (p *nativeActiveProfileCommitment) ReadVerifiedActiveProfileDigest() ([32]byte, error) {
	var none [32]byte
	if p == nil || p.owner == nil || check.IfNil(p.owner.args.Accounts) || check.IfNil(p.time) || p.time.GetAccountsAdapter() != p.owner.args.Accounts {
		return none, config.ErrDRWAProfileParams
	}
	source, ok := p.owner.args.Source.(NativeActiveProfileCommitmentSource)
	if !ok || check.IfNil(source) {
		return none, config.ErrDRWAProfileParams
	}
	header, err := p.time.EvaluatedHeaderTimeContext()
	if err != nil {
		return none, errors.Join(config.ErrDRWAProfileParams, vm.DRWAKeepClass(err, err))
	}
	if header == nil || p.expected != nil && header != p.expected {
		return none, config.ErrDRWAProfileParams
	}
	_, shard := header.HeaderIdentity()
	if shard != p.owner.args.SelfShardID {
		return none, config.ErrDRWAProfileParams
	}
	if _, _, _, _, err = header.ExecutionCoordinates(); err != nil {
		return none, errors.Join(config.ErrDRWAProfileParams, vm.DRWAKeepClass(err, err))
	}
	digest, err := source.ReadVerifiedActiveProfileDigestAt(header)
	if err != nil {
		return none, keepNodeLocalFault(err, config.ErrDRWAProfileParams)
	}
	if digest == none {
		return none, config.ErrDRWAProfileParams
	}
	// Do not keep the header lease across the owning source's own native
	// reads. Confirm the same live capability again before returning data.
	after, err := p.time.EvaluatedHeaderTimeContext()
	if err != nil {
		return none, errors.Join(config.ErrDRWAProfileParams, vm.DRWAKeepClass(err, err))
	}
	if after != header {
		return none, config.ErrDRWAProfileParams
	}
	if _, _, _, _, err = after.ExecutionCoordinates(); err != nil {
		return none, errors.Join(config.ErrDRWAProfileParams, vm.DRWAKeepClass(err, err))
	}
	return digest, nil
}

// BindNativeActiveProfileParams is construction-only, called by the native
// processing factory using its original evaluated-header source. Missing
// configured params leave the experimental component uninstalled. An absent
// runtime profile proof never supplies a default; each lookup refuses.
func (f *FinalityImport) BindNativeActiveProfileParams(time HeaderTimeSource) error {
	if f == nil {
		return config.ErrDRWAProfileParams
	}
	if f.args.MetaControlInitial == nil || f.args.MetaControlInitial.ProfileParams == nil {
		return nil
	}
	if f.activeProfileParams != nil || check.IfNil(f.args.Accounts) || check.IfNil(time) || time.GetAccountsAdapter() != f.args.Accounts {
		return config.ErrDRWAProfileParams
	}
	params, err := f.ConfiguredActiveProfileParams(&nativeActiveProfileCommitment{owner: f, time: time})
	if err != nil {
		return err
	}
	f.activeProfileParams = params
	return nil
}

// NativeActiveProfileParams returns the single factory-owned receiving
// component for native consumers. The returned resolver still independently
// rechecks current effectivity on every lookup.
func (f *FinalityImport) NativeActiveProfileParams() *ActiveProfileParams {
	if f == nil {
		return nil
	}
	return f.activeProfileParams
}

// NativeActiveProfileParamsAt is the GAS caller's exact-header view of the
// installed native profile resolver. A separate evaluated context cannot
// supply the class bound for this operation, even if it names the same hash.
// The source still proves actual active effectivity; this method selects no
// profile, release or class value.
func (f *FinalityImport) NativeActiveProfileParamsAt(header *HeaderTimeContext) (*ActiveProfileParams, error) {
	if f == nil || header == nil || f.activeProfileParams == nil {
		return nil, config.ErrDRWAProfileParams
	}
	current, ok := f.activeProfileParams.current.(*nativeActiveProfileCommitment)
	if !ok || current.owner != f || check.IfNil(current.time) {
		return nil, config.ErrDRWAProfileParams
	}
	scoped := *current
	scoped.expected = header
	return &ActiveProfileParams{artifact: f.activeProfileParams.artifact, current: &scoped}, nil
}

// P1PositionBounds reads the proposed data only after resolving the active
// profile. This is not the native DirectPositionBounds operation owner: that
// owner requires the independently qualified shard-local effectivity source
// and competent profile selection. No route is installed by this reader.
func (p *ActiveProfileParams) P1PositionBounds() (config.DRWAP1PositionBounds, error) {
	artifact, err := p.activeArtifact()
	if err != nil {
		return config.DRWAP1PositionBounds{}, err
	}
	return artifact.P1PositionBounds()
}
