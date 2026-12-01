package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// ErrRootEffectivity denotes an unestablished or blocking root-effectivity
// condition. This is an internal predicate cause, not a public result code.
var ErrRootEffectivity = errors.New("DRWA root effectivity not established")

// RootLineage identifies the three technical lineages in Part A 3.3. These
// values describe Go observations only, not allocated protocol/wire identifiers.
type RootLineage uint8

const (
	RootDrwaAuthAdmin RootLineage = iota + 1
	RootRecoveryAuthority
	RootNetworkGovernance
)

func (l RootLineage) valid() bool {
	return l == RootDrwaAuthAdmin || l == RootRecoveryAuthority || l == RootNetworkGovernance
}

// RootAuthorityVersion is an already verified, immutable authority reference.
// Its canonical encoding and hash algorithm belong to the authority owner.
type RootAuthorityVersion struct {
	Version uint64
	Hash    []byte
}

func (v RootAuthorityVersion) valid() bool { return len(v.Hash) != 0 }

func (v RootAuthorityVersion) equal(other RootAuthorityVersion) bool {
	return v.Version == other.Version && bytes.Equal(v.Hash, other.Hash)
}

// RootFencePhase identifies the logical effectivity barriers of Part A
// 1405-1420. No numeric value here is a consensus format.
type RootFencePhase uint8

const (
	RootFenceDisseminating RootFencePhase = iota + 1
	RootFenceTargetReadiness
	RootFenceCurrentConvergence
	RootFenceClearConvergence
	RootFenceTerminal
)

// RootTransitionProgress describes one fixed transition, already resolved
// against its canonical authority and convergence records by their owner.
// The shard lists must be canonical-final credits for this exact transition,
// lineage, phase and old/target references, not caller-submitted ACKs.
// Validate checks ordering only; it does not authenticate or write an ACK,
// admit a ceremony, advance a pointer, or create a terminal GAS.
type RootTransitionProgress struct {
	TransitionID                                   []byte
	Lineage                                        RootLineage
	Old, Target, Current                           RootAuthorityVersion
	Phase                                          RootFencePhase
	Active                                         bool
	Shards                                         uint32
	FenceACK, TargetReadyACK, CurrentACK, ClearACK []uint32
}

// rootACKCount accepts a bounded set of distinct execution-shard credits.
func rootACKCount(shards uint32, credits []uint32) (uint32, error) {
	if uint64(len(credits)) > uint64(shards) {
		return 0, ErrRootEffectivity
	}
	seen := make(map[uint32]struct{}, len(credits))
	for _, shard := range credits {
		if shard >= shards {
			return 0, ErrRootEffectivity
		}
		if _, duplicate := seen[shard]; duplicate {
			return 0, ErrRootEffectivity
		}
		seen[shard] = struct{}{}
	}
	return uint32(len(seen)), nil
}

// Validate checks the exact all-shard barriers. This is a read-only logical
// component pending the canonical record/ceremony producers. No caller may
// treat its success alone as permission to perform a protected operation.
func (p RootTransitionProgress) Validate() error {
	if len(p.TransitionID) == 0 || !p.Lineage.valid() || p.Shards == 0 || p.Shards > maxCarrierLegs ||
		!p.Old.valid() || !p.Target.valid() || !p.Current.valid() ||
		p.Old.Version == p.Target.Version || bytes.Equal(p.Old.Hash, p.Target.Hash) {
		return ErrRootEffectivity
	}
	fence, err := rootACKCount(p.Shards, p.FenceACK)
	if err != nil {
		return err
	}
	target, err := rootACKCount(p.Shards, p.TargetReadyACK)
	if err != nil {
		return err
	}
	current, err := rootACKCount(p.Shards, p.CurrentACK)
	if err != nil {
		return err
	}
	clear, err := rootACKCount(p.Shards, p.ClearACK)
	if err != nil {
		return err
	}
	switch p.Phase {
	case RootFenceDisseminating:
		if p.Active && p.Current.equal(p.Old) && target == 0 && current == 0 && clear == 0 {
			return nil
		}
	case RootFenceTargetReadiness:
		if p.Active && p.Current.equal(p.Old) && fence == p.Shards && current == 0 && clear == 0 {
			return nil
		}
	case RootFenceCurrentConvergence:
		if p.Active && p.Current.equal(p.Target) && fence == p.Shards && target == p.Shards && clear == 0 {
			return nil
		}
	case RootFenceClearConvergence:
		if !p.Active && p.Current.equal(p.Target) && fence == p.Shards && target == p.Shards && current == p.Shards {
			return nil
		}
	case RootFenceTerminal:
		if !p.Active && p.Current.equal(p.Target) && fence == p.Shards && target == p.Shards && current == p.Shards && clear == p.Shards {
			return nil
		}
	}
	return ErrRootEffectivity
}

// RootFenceReadKind distinguishes an explicitly proven absence/initial clear
// from a retained transition. A zero value or absent reader is not clear.
type RootFenceReadKind uint8

const (
	RootFenceProvenAbsent RootFenceReadKind = iota + 1
	RootFenceTransition
)

// RootEffectivityRead is an owner's verified current observation, not a
// deserialized certificate or a state writer. For an initial/absent fence the
// owner must establish the absence against canonical current state, together
// with the explicit current lineage pointer; a missing key is insufficient.
type RootEffectivityRead struct {
	Lineage    RootLineage
	Current    RootAuthorityVersion
	Kind       RootFenceReadKind
	Transition *RootTransitionProgress
}

// RootEffectivitySnapshot is bound to the token's exact current CEB. Required
// is the profile's verified complete applicable lineage set; an explicitly
// empty set is distinct from an unknown (nil) set.
type RootEffectivitySnapshot struct {
	Token    []byte
	Epoch    uint64
	CEBHash  []byte
	Required []RootLineage
	Reads    []RootEffectivityRead
}

// RootEffectivityReader is the boundary owed by the canonical root owner.
// It must resolve the current CEB, applicable profile and all required roots
// in the same evaluated state, verify exact current/finality/lineage bindings,
// and return an error for an absent or unestablished proof. No implementation
// is registered by this component; the canonical format, release authority,
// ceremony and native state producers are owner-input-dependent.
type RootEffectivityReader interface {
	ReadVerifiedRootEffectivity(token []byte, epoch uint64, cebHash []byte) (RootEffectivitySnapshot, error)
	IsInterfaceNil() bool
}

// RootOpenFenceCheck evaluates only the root portion of Q11. It deliberately
// does not implement SetupOpenFenceVerifier: prepared ownership and recovery
// fences are independent mandatory checks from their respective owner rows.
type RootOpenFenceCheck struct {
	reader RootEffectivityReader
}

func NewRootOpenFenceCheck(reader RootEffectivityReader) (*RootOpenFenceCheck, error) {
	if check.IfNil(reader) {
		return nil, ErrRootEffectivity
	}
	return &RootOpenFenceCheck{reader: reader}, nil
}

// VerifyNoBlockingRootFence uses an explicit current read; an absent or
// nonterminal/active transition, unknown lineage applicability, stale binding,
// or missing reader denies. A proven absence or fully acknowledged terminal
// observation is clear. This is not an OPEN authorization.
func (v *RootOpenFenceCheck) VerifyNoBlockingRootFence(token []byte, epoch uint64, cebHash []byte) error {
	if v == nil || check.IfNil(v.reader) || len(token) == 0 || len(cebHash) == 0 {
		return ErrRootEffectivity
	}
	snapshot, err := v.reader.ReadVerifiedRootEffectivity(bytes.Clone(token), epoch, bytes.Clone(cebHash))
	if err != nil {
		return errors.Join(ErrRootEffectivity, err)
	}
	if !bytes.Equal(snapshot.Token, token) || snapshot.Epoch != epoch || !bytes.Equal(snapshot.CEBHash, cebHash) ||
		snapshot.Required == nil || len(snapshot.Required) > 3 || len(snapshot.Reads) != len(snapshot.Required) {
		return ErrRootEffectivity
	}
	required := make(map[RootLineage]struct{}, len(snapshot.Required))
	for _, lineage := range snapshot.Required {
		if !lineage.valid() {
			return ErrRootEffectivity
		}
		if _, duplicate := required[lineage]; duplicate {
			return ErrRootEffectivity
		}
		required[lineage] = struct{}{}
	}
	for _, read := range snapshot.Reads {
		if _, ok := required[read.Lineage]; !ok || !read.Current.valid() {
			return ErrRootEffectivity
		}
		delete(required, read.Lineage)
		switch read.Kind {
		case RootFenceProvenAbsent:
			if read.Transition != nil {
				return ErrRootEffectivity
			}
		case RootFenceTransition:
			if read.Transition == nil || read.Transition.Lineage != read.Lineage ||
				!read.Transition.Current.equal(read.Current) || read.Transition.Phase != RootFenceTerminal ||
				read.Transition.Validate() != nil {
				return ErrRootEffectivity
			}
		default:
			return ErrRootEffectivity
		}
	}
	return nil
}
