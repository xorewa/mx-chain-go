package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
)

// Owner-decided Q9 fallback B: a distinct, canonically acknowledged pre-seal phase.
// C cannot be selected without a complete native assignment inventory,
// including unlisted role holders. These sources are assigned to the native
// admin/effect owners; the acknowledgement itself is no completeness proof.
const SetupPreSealAdminPhase = "SETUP_ADMIN_ACK"
const setupPreSealAdminPrefix = core.ProtectedKeyPrefix + "DRWA@setupPreSealAdmin@"

// SetupPreSealAdminSource must establish all local admin facts, including
// unlisted assignments, against the exact current CEB, with the local admin
// mutation window closed for this phase. An empty effect set alone is not
// sufficient. No caller-provided hash or partial role scan may satisfy it.
type SetupPreSealAdminSource interface {
	VerifyCompletePreSealAdminState(token []byte, epoch uint64, cebHash []byte, shard uint32, expected []byte) error
	IsInterfaceNil() bool
}

// SetupPreSealAdminFence is the owning metachain proof that the same
// pre-seal phase's admin mutation fence is complete and still held,
// including all its effect origins. It is checked before opening/crediting
// the phase and again before sealing, not inferred from a stale ACK.
type SetupPreSealAdminFence interface {
	VerifyPreSealAdminFence(token []byte, epoch uint64, cebHash []byte) error
	IsInterfaceNil() bool
}

func (o *SetupOrigin) RequirePreSealAdminPhase() { o.preSealRequired = true }

func (o *SetupOrigin) SetPreSealAdminFence(fence SetupPreSealAdminFence) error {
	if o == nil || !o.preSealRequired || check.IfNil(fence) || o.preSealFence != nil {
		return ErrSetupOrigin
	}
	o.preSealFence = fence
	return nil
}

func (o *SetupOrigin) verifyPreSealFence(token []byte, epoch uint64, hash []byte) error {
	if !o.preSealRequired {
		return ErrSetupOrigin
	}
	// The concrete native admin owner, when selected experimentally, is
	// rechecked at each existing admission, evidence credit and seal call.
	// Its proof is not a substitute for the complete all-origin fence.
	if o.nativeAdminFence != nil {
		if err := o.nativeAdminFence.verifyHeld(token, epoch, hash); err != nil {
			return errors.Join(ErrSetupOrigin, err)
		}
	}
	if check.IfNil(o.preSealFence) {
		return ErrSetupOrigin
	}
	return o.preSealFence.VerifyPreSealAdminFence(bytes.Clone(token), epoch, bytes.Clone(hash))
}

// verifyPreSealReadiness requires all the readiness acknowledgements and
// callbacks before opening the distinct admin phase.
func (o *SetupOrigin) verifyPreSealReadiness(token []byte) error {
	t, err := o.transition(token, setupReadinessPhase)
	if err != nil {
		return err
	}
	records := &convergenceRecords{codec: o.codec, boundary: o.boundary, maxShards: len(t.shards), host: o.args.Host}
	key, binding, err := records.encode(t)
	if err != nil {
		return err
	}
	progress, err := records.load(key, binding, len(t.shards))
	if err != nil || !progress.full() {
		return keepNodeLocalFault(err, ErrSetupOrigin)
	}
	effect, err := controlBindingEffect(o.codec, binding, setupPhaseEffectTag)
	if err != nil {
		return err
	}
	return completeControlFunding(o.args.Funding, SetupPhaseCarrierClass, effect, uint32(len(t.shards)))
}

func (o *SetupOrigin) transitionPhases(next string) []string {
	return setupRequiredPhases(next, o.preSealRequired)
}

func setupRequiredPhases(next string, preSeal bool) []string {
	if next == "SETUP_SEALED" && preSeal {
		return []string{setupReadinessPhase, SetupPreSealAdminPhase}
	}
	return setupTransitionPhases[next]
}

func (s *SetupShard) SetPreSealAdminSource(source SetupPreSealAdminSource) error {
	if s == nil || check.IfNil(source) || s.preSealAdmin != nil {
		return ErrSetupShard
	}
	s.preSealAdmin = source
	return nil
}

func setupExpectedAdmin(codec *registrationRecords, token []byte, epoch uint64, hash []byte) ([]byte, error) {
	account, err := codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	raw, err := codec.currentAdminBody(account, token, epoch, hash)
	if err != nil {
		return nil, err
	}
	body, err := decodeCEB(codec, raw)
	if err != nil || !bytes.Equal(body.token, token) || body.epoch != epoch || len(body.expectedTokenAdminStateHash) != codec.hasher.Size() {
		return nil, ErrSetupAdminState
	}
	return bytes.Clone(body.expectedTokenAdminStateHash), nil
}

func setupPreSealItem(codec *registrationRecords, binding []byte, shard uint32, expected []byte) ([]byte, []byte, error) {
	body, err := codec.frame(binding, binary.BigEndian.AppendUint32(nil, shard), expected)
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(setupPreSealAdminPrefix), codec.hasher.Compute(string(binding))...), codec.hasher.Compute(string(body)), nil
}

func (s *SetupShard) preSeal(token []byte, epoch uint64, hash, binding []byte, repeat bool) error {
	if check.IfNil(s.preSealAdmin) {
		return ErrSetupShard
	}
	if err := s.VerifySetupReadiness(token, epoch); err != nil {
		return err
	}
	expected, err := setupExpectedAdmin(s.codec, token, epoch, hash)
	if err != nil {
		return err
	}
	shard := s.args.Coordinator.SelfId()
	if s.nativeAdminInventory != nil {
		if err = s.nativeAdminInventory.Verify(token, epoch, hash); err != nil {
			return err
		}
	}
	if err = s.preSealAdmin.VerifyCompletePreSealAdminState(bytes.Clone(token), epoch, bytes.Clone(hash), shard, bytes.Clone(expected)); err != nil {
		return err
	}
	key, value, err := setupPreSealItem(s.codec, binding, shard, expected)
	if err != nil {
		return err
	}
	if err = s.closeAdminWindow(token, epoch, hash, repeat); err != nil {
		return err
	}
	if repeat {
		_, retained, e := s.item(key)
		if e != nil || !bytes.Equal(retained, value) {
			return keepNodeLocalFault(e, ErrSetupShard)
		}
		return nil
	}
	if err = s.put(key, value); err != nil {
		return err
	}
	return s.ack.Acknowledge(binding)
}
