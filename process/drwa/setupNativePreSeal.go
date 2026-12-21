package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// SetupNativePreSealFence combines the current authoritative token-admin
// record with the actual origin accumulator. Opening the confirmation phase
// atomically establishes its durable origin fence: the same OpenEffects
// owner used by every admitted effect origin rejects new effects in SETUP
// while the phase record exists. No separate unpriced fence record is needed.
type SetupNativePreSealFence struct {
	origin *SetupOrigin
	admin  *SetupAdminState
	open   *OpenEffects
}

// NewSetupNativePreSealFence binds only over one native account store and
// the origin's authoritative admin verifier. All mandatory effect origins
// must maintain this accumulator before a node admits this construction.
func NewSetupNativePreSealFence(origin *SetupOrigin, admin *SetupAdminState, open *OpenEffects) (*SetupNativePreSealFence, error) {
	if origin == nil || admin == nil || open == nil || !origin.preSealRequired || open.preSealOrigin != nil ||
		origin.codec.state.accounts != admin.codec.state.accounts || open.codec.state.accounts != origin.codec.state.accounts ||
		admin.args.Shards != origin.args.Seal.args.Shards ||
		(!check.IfNil(admin.args.Evidence) && admin.args.Evidence != origin) {
		return nil, ErrSetupAdminState
	}
	// These are the actual owners, not two detached sources of empty state.
	fence := &SetupNativePreSealFence{origin: origin, admin: admin, open: open}
	if err := origin.SetPreSealAdminFence(fence); err != nil {
		return nil, err
	}
	admin.args.OpenEffects = open.Read
	admin.args.Evidence = origin
	open.preSealOrigin = origin
	return fence, nil
}

// BindNativePreSealAdmin installs the actual meta record reader, accumulator
// and all-shard canonical B phase verifier over the setup owner's validated
// store and bounds. It is a construction-only binding.
func (s *SetupOperations) BindNativePreSealAdmin(open *OpenEffects, reader TokenAdminRecordReader) error {
	if s == nil || s.admin != nil || open == nil || check.IfNil(reader) {
		return ErrSetupAdminState
	}
	o := s.args.Origin
	admin, err := NewSetupAdminState(ArgsSetupAdminState{Accounts: o.codec.state.accounts, Marshaller: o.codec.marshaller, Hasher: o.codec.hasher,
		RecordBytes: o.codec.maxBytes, Shards: o.args.Seal.args.Shards, Reader: reader, OpenEffects: open.Read})
	if err != nil {
		return err
	}
	// The classified factory binds the native prerequisite owners before
	// this call. Require the selected FT role pair on that exact verifier,
	// including its later seal recheck. Older isolated component verifiers
	// are not classified native installation.
	admin.requireOriginFTRolePair = s.nativeOpenOwnersRequired
	if _, err = NewSetupNativePreSealFence(o, admin, open); err != nil {
		return err
	}
	s.admin = admin
	return nil
}

func (f *SetupNativePreSealFence) IsInterfaceNil() bool { return f == nil }

func (f *SetupNativePreSealFence) VerifyPreSealAdminFence(token []byte, epoch uint64, hash []byte) error {
	if f == nil || f.open.preSealOrigin != f.origin {
		return ErrSetupAdminState
	}
	_, err := f.admin.verifyMetaSetupAdminState(token, epoch, hash)
	return err
}

// preSealLocked answers from the exact current phase record rather than
// process memory. Called only in SETUP; an unknown record or binding refuses.
func (o *SetupOrigin) preSealLocked(token []byte) (bool, error) {
	t, err := o.transition(token, SetupPreSealAdminPhase)
	if err != nil {
		return false, err
	}
	r := &convergenceRecords{codec: o.codec, boundary: o.boundary, maxShards: len(t.shards), host: o.args.Host}
	key, binding, err := r.encode(t)
	if err != nil {
		return false, err
	}
	raw, err := r.read(key)
	if err != nil || len(raw) == 0 {
		return false, err
	}
	_, err = r.load(key, binding, len(t.shards))
	return err == nil, err
}

// VerifyShardAdminState uses the canonical B phase whose presenter checked
// each shard's distinct exact admin item under the current CEB. A full phase,
// exact terminal carrier, and consumed parent (where applicable) are needed.
func (o *SetupOrigin) VerifyShardAdminState(token []byte, epoch uint64, hash []byte, shard uint32, expected []byte) error {
	if o == nil || !o.preSealRequired || shard >= o.args.Seal.args.Shards {
		return ErrSetupAdminState
	}
	return o.verifyAllShardAdminState(token, epoch, hash, expected, o.args.Seal.args.Shards)
}

// verifyAllShardAdminState verifies the same complete native phase once.
// Each individual shard check above already derives precisely this binding,
// verifies the full configured target bitmap, and checks terminal funding for
// every target; it does not read a shard-specific record on the metachain.
// This read-only result is not retained and never replaces local evidence
// credit or the separate recheck before a lifecycle write.
func (o *SetupOrigin) verifyAllShardAdminState(token []byte, epoch uint64, hash, expected []byte, shards uint32) error {
	if o == nil || !o.preSealRequired || shards == 0 || shards != o.args.Seal.args.Shards {
		return ErrSetupAdminState
	}
	currentEpoch, phase, currentHash, err := o.args.Seal.current(token)
	if err != nil || currentEpoch != epoch || !bytes.Equal(currentHash, hash) ||
		(phase != "SETUP" && phase != "SETUP_SEALED") {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	}
	actual, err := setupExpectedAdmin(o.codec, token, epoch, hash)
	if err != nil || !bytes.Equal(actual, expected) {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	}
	if err = o.verifyPreSealFence(token, epoch, hash); err != nil {
		return err
	}
	t, err := o.transitionToCome(token, epoch, hash, SetupPreSealAdminPhase)
	if err != nil {
		return err
	}
	if _, err = o.setupApplicationProof(t, false); err != nil {
		return errors.Join(ErrSetupAdminState, err)
	}
	effect, err := controlPhaseEffect(o.codec, t, o.args.Seal.args.Shards, setupPhaseEffectTag)
	if err != nil {
		return err
	}
	return completeControlFunding(o.args.Funding, SetupPhaseCarrierClass, effect, o.args.Seal.args.Shards)
}

// The local admin mutation gate is closed in the very same journal as the
// B confirmation. A repeat must prove the original exact closure.
func (s *SetupShard) closeAdminWindow(token []byte, epoch uint64, hash []byte, repeat bool) error {
	value, err := s.codec.frame(binary.BigEndian.AppendUint64(nil, epoch), hash)
	if err != nil {
		return err
	}
	key := setupAdminWindowKey(token)
	if repeat {
		_, retained, e := s.item(key)
		if e != nil || !bytes.Equal(retained, value) {
			return keepNodeLocalFault(e, ErrSetupShard)
		}
		return nil
	}
	return s.put(key, value)
}

var _ SetupPreSealAdminFence = (*SetupNativePreSealFence)(nil)
var _ SetupPreSealAdminSource = (*SetupNativePreSealAdminSource)(nil)
var _ ShardAdminStateEvidence = (*SetupOrigin)(nil)
