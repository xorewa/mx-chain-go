package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
)

const setupAdminMutationFencePrefix = core.ProtectedKeyPrefix + "DRWA@setupAdminMutationFence@"

// setupAdminMutationFence is the pending Q9 B native mutation-owner
// component. The protected marker is derived from the exact current CEB
// and independent native management record; a caller cannot select its
// epoch, hash or claimed assignments. Only an admitted setup action may
// call close, within its native rollback journal.
//
// This component covers AdminEffects.Open, not the still missing total
// origin inventory or an authenticated PA admission operation. It is not
// installed as SetupPreSealAdminFence in the production factory. No release
// or replacement policy is selected; the experimental marker is monotone.
type setupAdminMutationFence struct {
	origin *SetupOrigin
	admin  *AdminEffects
	facts  *SetupAdminState
}

func newSetupAdminMutationFence(origin *SetupOrigin, admin *AdminEffects, facts *SetupAdminState) (*setupAdminMutationFence, error) {
	if origin == nil || admin == nil || facts == nil || admin.preSealFence != nil || origin.nativeAdminFence != nil || admin.open == nil ||
		origin.codec.state.accounts != admin.codec.state.accounts || facts.codec.state.accounts != admin.codec.state.accounts ||
		admin.open.codec.state.accounts != admin.codec.state.accounts || admin.args.Shards != facts.args.Shards ||
		admin.args.Shards != origin.args.Seal.args.Shards {
		return nil, ErrSetupAdminState
	}
	fence := &setupAdminMutationFence{origin: origin, admin: admin, facts: facts}
	admin.preSealFence = fence
	origin.nativeAdminFence = fence
	return fence, nil
}

func setupAdminFenceKey(codec *registrationRecords, token []byte) ([]byte, error) {
	key, err := codec.frame(token)
	if err != nil {
		return nil, err
	}
	return append([]byte(setupAdminMutationFencePrefix), key...), nil
}

// read derives the protected token key with the existing framing and reads
// current native state, including after rollback.
func (f *setupAdminMutationFence) read(token []byte) ([]byte, error) {
	key, err := setupAdminFenceKey(f.origin.codec, token)
	if err != nil {
		return nil, err
	}
	account, err := f.origin.codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	raw, _, err := account.RetrieveValue(key)
	return raw, err
}

// rejectMutation is enforced before any new native admin carrier funding,
// journal write or output. A malformed fence fails closed too.
func (f *setupAdminMutationFence) rejectMutation(token []byte) error {
	raw, err := f.read(token)
	if err != nil || len(raw) != 0 {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	}
	return nil
}

// expected derives the fence from native facts and readiness, not merely
// an empty accumulator. Independently re-read the accumulator owned by the
// actual gated admin origin rather than trusting the facts reader's callback.
func (f *setupAdminMutationFence) expected(token []byte) ([]byte, error) {
	if f == nil || f.admin.preSealFence != f || f.origin.nativeAdminFence != f {
		return nil, ErrSetupAdminState
	}
	epoch, phase, hash, err := f.origin.args.Seal.current(token)
	if err != nil || (phase != "SETUP" && phase != "SETUP_SEALED") {
		return nil, keepNodeLocalFault(err, ErrSetupAdminState)
	}
	t, err := f.origin.transitionToCome(token, epoch, hash, setupReadinessPhase)
	if err != nil {
		return nil, err
	}
	records := &convergenceRecords{codec: f.origin.codec, boundary: f.origin.boundary, maxShards: len(t.shards), host: f.origin.args.Host}
	key, binding, err := records.encode(t)
	if err != nil {
		return nil, err
	}
	progress, err := records.load(key, binding, len(t.shards))
	if err != nil || !progress.full() {
		return nil, keepNodeLocalFault(err, ErrSetupAdminState)
	}
	effect, err := controlBindingEffect(f.origin.codec, binding, setupPhaseEffectTag)
	if err != nil {
		return nil, err
	}
	if err = completeControlFunding(f.origin.args.Funding, SetupPhaseCarrierClass, effect, uint32(len(t.shards))); err != nil {
		return nil, err
	}
	facts, err := f.facts.verifyMetaSetupAdminState(token, epoch, hash)
	if err != nil {
		return nil, err
	}
	count, root, err := f.admin.open.OpenEffects(token)
	if err != nil || count != 0 || !bytes.Equal(root, common.EmptyTrieHash) {
		return nil, keepNodeLocalFault(err, ErrSetupAdminState)
	}
	return f.origin.codec.frame(token, binary.BigEndian.AppendUint64(nil, epoch), hash, facts)
}

// close is a candidate internal operation, not a public driver. Its owning
// authenticated action and all-effect inventory must be selected before it
// can be installed. It makes no acknowledgement or remote completeness claim.
func (f *setupAdminMutationFence) close(token []byte) error {
	if f == nil {
		return ErrSetupAdminState
	}
	_, phase, _, err := f.origin.args.Seal.current(token)
	if err != nil || phase != "SETUP" {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	}
	want, err := f.expected(token)
	if err != nil {
		return err
	}
	held, err := f.read(token)
	if err != nil {
		return err
	}
	if len(held) != 0 {
		if !bytes.Equal(held, want) {
			return ErrSetupAdminState
		}
		return nil
	}
	key, err := setupAdminFenceKey(f.origin.codec, token)
	if err != nil {
		return err
	}
	account, err := f.origin.codec.state.systemAccount()
	if err != nil {
		return err
	}
	_, _, blockEpoch, err := f.admin.args.Block.ExecutingBlock()
	if err != nil {
		return err
	}
	return f.admin.budget().retain(account, blockEpoch, scopedAdmissionWrite{key, want})
}

// verifyHeld is re-usable at phase admission and seal without changing state.
// It proves the concrete admin origin is still fenced and the same exact
// native facts are current. It is not a full SetupPreSealAdminFence proof.
func (f *setupAdminMutationFence) verifyHeld(token []byte, epoch uint64, hash []byte) error {
	want, err := f.expected(token)
	if err != nil {
		return err
	}
	fields, err := f.origin.codec.unframe(want, 4)
	if err != nil || len(fields[1]) != 8 || binary.BigEndian.Uint64(fields[1]) != epoch || !bytes.Equal(fields[2], hash) {
		return ErrSetupAdminState
	}
	held, err := f.read(token)
	if err != nil || !bytes.Equal(held, want) {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	}
	return nil
}
