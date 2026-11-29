package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"

	"github.com/multiversx/mx-chain-go/state"
)

// bootstrapReadinessPhase is the one phase of the bootstrap readiness family.
const bootstrapReadinessPhase = "TYPE_PROFILE_READINESS"

// bootstrapAuthorityReferences returns the dependency references of the
// programme authority sets a bootstrap intent proposes: for each set
// {"authority:" + its role, its identifier, its 8-byte version, its hash}.
// It is the list of the bootstrap phase's dependency hash ("authority/profile
// dependency hash", Part A L2353-2367) and of a programme's authority bundle
// hash. The intent's bodies must decode and carry the hashes the intent
// lists. EXPERIMENTAL, as the reference form of the CEB format is.
func bootstrapAuthorityReferences(bodies *authorityBodyCodec, intent bootstrapIntentBody) ([]LocalDependencyReference, error) {
	if bodies == nil || len(intent.proposedProgramAuthoritySetBodies) == 0 ||
		len(intent.proposedProgramAuthoritySetBodies) != len(intent.proposedProgramAuthoritySetHashes) {
		return nil, errInvalidRegistrationRecord
	}
	references := make([]LocalDependencyReference, len(intent.proposedProgramAuthoritySetBodies))
	for i, raw := range intent.proposedProgramAuthoritySetBodies {
		body, err := bodies.decode(raw)
		if err != nil || !bytes.Equal(body.hash, intent.proposedProgramAuthoritySetHashes[i]) {
			return nil, errInvalidRegistrationRecord
		}
		references[i] = LocalDependencyReference{Kind: append([]byte(cebAuthorityKind), body.role...), ID: bytes.Clone(body.id),
			Version: bytes.Clone(body.version), Hash: bytes.Clone(body.hash)}
	}
	return references, nil
}

// bootstrapDependencyTag names the authority/profile dependency commitment of
// the bootstrap readiness phase. EXPERIMENTAL.
const bootstrapDependencyTag = "DRWA/BOOTSTRAP_DEPENDENCIES/experimental1"

// bootstrapDependencyCommitment is the "authority/profile dependency hash" a
// shard's bootstrap acknowledgement commits to (Part A L2360; owner decision
// 76): the hash of {tag, the dependency commitment over the intent's
// programme authority sets, creation profile, public schema profile, network
// profile}. The three profile values are the bytes the stored intent holds
// (Part A L2134-2150), unchanged and of any length (the intent's codec admits
// no empty one). They are COMMITTED, NOT CONTENT-VERIFIED: no row defines what
// content stands behind a profile value, and no node holds such content
// before the genesis CEB.
func bootstrapDependencyCommitment(records *registrationRecords, authorities, creationProfile, publicSchemaProfile, networkProfile []byte) ([]byte, error) {
	if records == nil || len(authorities) != records.hasher.Size() {
		return nil, errInvalidRegistrationRecord
	}
	raw, err := records.frame([]byte(bootstrapDependencyTag), authorities, creationProfile, publicSchemaProfile, networkProfile)
	if err != nil {
		return nil, errInvalidRegistrationRecord
	}
	return records.hasher.Compute(string(raw)), nil
}

// bootstrapReadinessTransition is the one definition of the bootstrap
// readiness phase of a registered token (family BOOTSTRAP_READINESS, phase
// TYPE_PROFILE_READINESS, version 1, every execution shard). It is a pure
// function of the consumed intent, the token, the reserved manager and the
// number of execution shards; the registration that creates the phase, the
// family owner that verifies it and activation that completes it all use it.
//
//   - action and digest: the intent's identifier and digest;
//   - target: the hash of the token-scoped bootstrap state every shard must
//     hold: the Activation record BootstrapDeny of this token and intent, the
//     intent's token family and creation profile, the manager, and registry
//     membership;
//   - dependencies: the authority/profile dependency commitment
//     (bootstrapDependencyCommitment): the commitment over the intent's
//     programme authority sets and the intent's three profile values;
//   - lineage: {network domain, token, intent identifier, intent digest,
//     CONSUMED};
//   - predecessor: the hash of the token-to-intent association record the
//     registration writes.
//
// EXPERIMENTAL: the documents fix what an acknowledgement commits to (Part A
// L2353-2367), not this binding's bytes.
func bootstrapReadinessTransition(records *registrationRecords, bodies *authorityBodyCodec, token []byte, intent *bootstrapIntentRecord,
	manager []byte, shards uint32) (convergenceTransition, error) {
	var none convergenceTransition
	if records == nil || intent == nil || shards == 0 || len(intent.digest) != records.hasher.Size() {
		return none, errInvalidRegistrationRecord
	}
	_, digest, id, err := records.identity(intent.body)
	if err != nil || !bytes.Equal(digest, intent.digest) {
		return none, errInvalidRegistrationRecord
	}
	hash := func(fields ...[]byte) ([]byte, error) {
		raw, e := records.frame(fields...)
		if e != nil {
			return nil, e
		}
		return records.hasher.Compute(string(raw)), nil
	}
	activation, err := records.frame(token, id, []byte("BootstrapDeny"))
	if err != nil {
		return none, err
	}
	target, err := hash(activation, intent.body.requestedTokenFamily, intent.body.creationProfile, manager, []byte{1})
	if err != nil {
		return none, err
	}
	references, err := bootstrapAuthorityReferences(bodies, intent.body)
	if err != nil {
		return none, err
	}
	authorities, err := LocalDependencyCommitment(records.hasher, references)
	if err != nil {
		return none, err
	}
	dependencies, err := bootstrapDependencyCommitment(records, authorities, intent.body.creationProfile, intent.body.publicSchemaProfile,
		intent.body.networkProfile)
	if err != nil {
		return none, err
	}
	lineage, err := records.frame(intent.body.networkDomain, token, id, digest, []byte("CONSUMED"))
	if err != nil {
		return none, err
	}
	predecessor, err := hash(token, id, digest, intent.encoded, manager)
	if err != nil {
		return none, err
	}
	ids := make([][]byte, shards)
	list := make([]uint32, shards)
	for i := range ids {
		ids[i], list[i] = binary.BigEndian.AppendUint32(nil, uint32(i)), uint32(i)
	}
	requiredSet, err := hash(ids...)
	if err != nil {
		return none, err
	}
	return convergenceTransition{action: id, digest: digest, token: bytes.Clone(token), version: 1, target: target,
		dependencies: dependencies, requiredSet: requiredSet, shards: list,
		context: &convergencePhaseContext{family: []byte(ConvergenceFamilyBootstrap), phase: []byte(bootstrapReadinessPhase),
			lineage: lineage, predecessor: predecessor}}, nil
}

// ErrBootstrapReadiness refuses a bootstrap readiness phase that is not the
// one phase of a registered token on this node.
var ErrBootstrapReadiness = errors.New("invalid DRWA bootstrap readiness")

// ArgsBootstrapReadinessOrigin holds the native dependencies of the metachain
// owner of the bootstrap readiness family. No value has a default.
type ArgsBootstrapReadinessOrigin struct {
	Accounts    state.AccountsAdapter
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	RecordBytes int
	// Bounds of the authority bodies an intent carries.
	FieldBytes, RoleBytes, MaxMembers int
	// Shards is the number of execution shards; every one is required.
	Shards uint32
}

// BootstrapReadinessOrigin is the metachain's owner of the bootstrap
// readiness family (ConvergenceFamilyBootstrap) on the node's convergence
// host. A phase is admitted only when it is, field for field, the one phase
// bootstrapReadinessTransition defines for a token this node's state holds as
// registered: the association of the token, its consumed intent and the
// manager the association names. It reads only.
type BootstrapReadinessOrigin struct {
	args   ArgsBootstrapReadinessOrigin
	codec  *registrationRecords
	bodies *authorityBodyCodec
}

// NewBootstrapReadinessOrigin creates the owner. It reads no state.
func NewBootstrapReadinessOrigin(args ArgsBootstrapReadinessOrigin) (*BootstrapReadinessOrigin, error) {
	if args.Shards == 0 || args.FieldBytes <= 0 || args.RoleBytes <= 0 || args.MaxMembers <= 0 {
		return nil, ErrBootstrapReadiness
	}
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.RecordBytes)
	if err != nil {
		return nil, errors.Join(ErrBootstrapReadiness, err)
	}
	bodies, err := newAuthorityBodyCodec(codec, authorityBodyBounds{args.RecordBytes, args.FieldBytes, args.RoleBytes, args.MaxMembers})
	if err != nil {
		return nil, errors.Join(ErrBootstrapReadiness, err)
	}
	return &BootstrapReadinessOrigin{args: args, codec: codec, bodies: bodies}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (o *BootstrapReadinessOrigin) IsInterfaceNil() bool { return o == nil }

// transition returns the bootstrap readiness phase of a registered token, from
// this node's state.
func (o *BootstrapReadinessOrigin) transition(token []byte) (convergenceTransition, error) {
	intent, manager, err := o.codec.registeredToken(token)
	if err != nil {
		return convergenceTransition{}, err
	}
	return bootstrapReadinessTransition(o.codec, o.bodies, token, intent, manager, o.args.Shards)
}

// VerifyTransition is ConvergenceFamilyOwner.
func (o *BootstrapReadinessOrigin) VerifyTransition(binding ConvergenceBinding) error {
	if string(binding.Family) != ConvergenceFamilyBootstrap || string(binding.Phase) != bootstrapReadinessPhase {
		return ErrBootstrapReadiness
	}
	t, err := o.transition(binding.Token)
	if err != nil {
		return errors.Join(ErrBootstrapReadiness, err)
	}
	if binding.Version != t.version || !completeShardSet(binding.Shards, o.args.Shards) ||
		!bytes.Equal(binding.Action, t.action) || !bytes.Equal(binding.Digest, t.digest) ||
		!bytes.Equal(binding.Target, t.target) || !bytes.Equal(binding.Dependencies, t.dependencies) ||
		!bytes.Equal(binding.RequiredSet, t.requiredSet) ||
		!bytes.Equal(binding.Lineage, t.context.lineage) || !bytes.Equal(binding.Predecessor, t.context.predecessor) {
		return ErrBootstrapReadiness
	}
	return nil
}

// phaseTransition is PhaseTransitionSource: the bootstrap readiness phase of
// a registered token.
func (o *BootstrapReadinessOrigin) phaseTransition(token []byte) (convergenceTransition, error) {
	return o.transition(token)
}
