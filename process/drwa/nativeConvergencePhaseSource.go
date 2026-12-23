package drwa

import (
	"bytes"
	"encoding/binary"
)

// nativeConvergencePhaseSource presents only a phase derived from the
// installed family's current native head. The host independently verifies
// the resulting binding before an acknowledgement can be credited.
type nativeConvergencePhaseSource struct {
	owner *NativeConvergenceRecordOwner
	phase string
}

// NativePhaseSource returns the installed native family's source for a phase
// whose full shard set is reconstructable from its retained head. The admin
// subset and legacy currentization are outside this source.
func (h *ConvergenceHost) NativePhaseSource(family, phase string) (PhaseTransitionSource, error) {
	if h == nil {
		return nil, ErrNativeConvergenceFamilyUnavailable
	}
	o, ok := h.args.Owners[family].(*NativeConvergenceRecordOwner)
	if !ok || o == nil || !nativeConvergencePhaseDefined(family, phase) {
		return nil, ErrNativeConvergenceFamilyUnavailable
	}
	return &nativeConvergencePhaseSource{owner: o, phase: phase}, nil
}

func nativeConvergencePhaseDefined(family, phase string) bool {
	switch family {
	case ConvergenceFamilyCEB:
		switch phase {
		case "CLOSURE_ACK", "DRWAQuiescenceAck", "ADMIN_QUIESCENCE_ACK", "PREPARED_ACK":
			return true
		}
	case ConvergenceFamilyContinuation:
		switch phase {
		case "cancellation-fence", "CLOSURE_ACK", "DRWAQuiescenceAck", "CURRENT_ACK":
			return true
		}
	case ConvergenceFamilyRecoveryCEB:
		return phase == "PREPARED_ACK" || phase == "CURRENT_ACK"
	case ConvergenceFamilyRebindFence:
		return phase == "FENCE_ACTIVATION_ACK" || phase == "FENCE_CLEAR_ACK"
	case ConvergenceFamilyRoot:
		switch phase {
		case "ROOT_FENCE_ACK", "ROOT_TARGET_READY_ACK", "ROOT_CURRENT_ACK", "ROOT_FENCE_CLEAR_ACK":
			return true
		}
	case ConvergenceFamilyRetirement:
		return phase == "TERMINAL_ATTESTATION"
	}
	return false
}

func (s *nativeConvergencePhaseSource) phaseTransition(token []byte) (convergenceTransition, error) {
	var none convergenceTransition
	if s == nil || s.owner == nil || s.owner.gate == nil || s.owner.shards == 0 {
		return none, ErrNativeConvergenceFamilyUnavailable
	}
	o := s.owner
	c := o.gate.codec
	var t convergenceTransition
	var err error
	switch o.family {
	case ConvergenceFamilyCEB, ConvergenceFamilyContinuation:
		t, err = o.requalificationTransition(token, s.phase)
		if err != nil && deterministicCause(err) && o.family == ConvergenceFamilyCEB && s.phase == "DRWAQuiescenceAck" {
			t, err = o.recoveryTransition(token, s.phase)
		}
	case ConvergenceFamilyRecoveryCEB, ConvergenceFamilyRebindFence:
		t, err = o.recoveryTransition(token, s.phase)
	case ConvergenceFamilyRoot:
		t, err = o.rootTransition(token, s.phase)
	case ConvergenceFamilyRetirement:
		t, err = o.retirementTransition(token, s.phase)
	default:
		return none, ErrNativeConvergenceFamilyUnavailable
	}
	if err != nil {
		return none, keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	}
	if len(t.shards) == 0 {
		ids := make([][]byte, o.shards)
		t.shards = make([]uint32, o.shards)
		for i := range ids {
			t.shards[i] = uint32(i)
			ids[i] = binary.BigEndian.AppendUint32(nil, uint32(i))
		}
		set, e := c.frame(ids...)
		if e != nil {
			return none, keepNodeLocalFault(e, ErrNativeConvergenceFamilyUnavailable)
		}
		t.requiredSet = c.hasher.Compute(string(set))
	}
	records := &convergenceRecords{codec: c, maxShards: int(o.shards)}
	_, binding, err := records.encode(t)
	if err != nil {
		return none, keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	}
	b, err := decodeConvergenceBinding(c, binding)
	if err != nil {
		return none, keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	}
	if err = o.VerifyTransition(*b); err != nil {
		return none, keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	}
	return t, nil
}

func nativeTransitionFromBinding(b *ConvergenceBinding) (convergenceTransition, error) {
	if b == nil || len(b.Lineage) == 0 || len(b.Predecessor) == 0 {
		return convergenceTransition{}, ErrNativeConvergenceFamilyUnavailable
	}
	return convergenceTransition{action: bytes.Clone(b.Action), digest: bytes.Clone(b.Digest), token: bytes.Clone(b.Token),
		target: bytes.Clone(b.Target), dependencies: bytes.Clone(b.Dependencies), version: b.Version,
		requiredSet: bytes.Clone(b.RequiredSet), shards: append([]uint32(nil), b.Shards...),
		context: &convergencePhaseContext{family: bytes.Clone(b.Family), phase: bytes.Clone(b.Phase),
			lineage: bytes.Clone(b.Lineage), predecessor: bytes.Clone(b.Predecessor)}}, nil
}

func (o *NativeConvergenceRecordOwner) rootTransition(token []byte, phase string) (convergenceTransition, error) {
	if o.root == nil || o.root.source == nil {
		return convergenceTransition{}, ErrNativeConvergenceFamilyUnavailable
	}
	selected, err := o.root.source.ReadSelectedRoot()
	if err != nil {
		return convergenceTransition{}, err
	}
	index := map[string]int{"ROOT_FENCE_ACK": 0, "ROOT_TARGET_READY_ACK": 1,
		"ROOT_CURRENT_ACK": 2, "ROOT_FENCE_CLEAR_ACK": 3}[phase]
	b, err := decodeConvergenceBinding(o.gate.codec, selected.PhaseBindings[index])
	if err != nil {
		return convergenceTransition{}, keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	}
	if b == nil || !bytes.Equal(b.Token, token) || string(b.Family) != o.family || string(b.Phase) != phase {
		return convergenceTransition{}, ErrNativeConvergenceFamilyUnavailable
	}
	return nativeTransitionFromBinding(b)
}

func (o *NativeConvergenceRecordOwner) retirementTransition(token []byte, phase string) (convergenceTransition, error) {
	if o.retirement == nil || o.retirement.gas == nil || o.retirement.plans == nil || phase != "TERMINAL_ATTESTATION" {
		return convergenceTransition{}, ErrNativeConvergenceFamilyUnavailable
	}
	live, err := o.retirement.gas.liveTokenActions(token)
	if err != nil {
		return convergenceTransition{}, keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	}
	if live.total != 1 || len(live.members) != 1 {
		return convergenceTransition{}, ErrNativeConvergenceFamilyUnavailable
	}
	gas, err := o.retirement.gas.readRetirementSingleton(token, live.members[0].id)
	if err != nil {
		return convergenceTransition{}, err
	}
	_, _, binding, err := o.retirement.plans.ReadRetainedTerminalPlan(bytes.Clone(token), bytes.Clone(gas.id), bytes.Clone(gas.proposal.payload))
	if err != nil {
		return convergenceTransition{}, keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	}
	if string(binding.Family) != o.family || string(binding.Phase) != phase || !bytes.Equal(binding.Token, token) {
		return convergenceTransition{}, ErrNativeConvergenceFamilyUnavailable
	}
	return nativeTransitionFromBinding(&binding)
}

func (o *NativeConvergenceRecordOwner) requalificationTransition(token []byte, phase string) (convergenceTransition, error) {
	var none convergenceTransition
	key, err := requalificationRecordKey(o.gate.codec, token)
	if err != nil {
		return none, err
	}
	raw, err := o.record(key)
	if err != nil {
		return none, err
	}
	h, err := decodeRequalificationHead(o.gate.codec, raw, token)
	if err != nil {
		return none, err
	}
	prior := map[string]string{"CLOSURE_ACK": "CLOSING", "DRWAQuiescenceAck": "CLOSED",
		"ADMIN_QUIESCENCE_ACK": "PREPARED", "PREPARED_ACK": "ADMIN_DRAINED"}
	if o.family == ConvergenceFamilyContinuation {
		prior = map[string]string{"cancellation-fence": "CANCELLED", "CLOSURE_ACK": "CANCEL_FENCED",
			"DRWAQuiescenceAck": "CANCEL_CLOSED", "CURRENT_ACK": "CANCEL_DRAINED"}
	}
	if prior[phase] == "" || h.phase != prior[phase] {
		return none, ErrNativeConvergenceFamilyUnavailable
	}
	lineage, err := o.gate.codec.frame(h.action, binary.BigEndian.AppendUint64(nil, h.generation))
	if err != nil {
		return none, err
	}
	t := convergenceTransition{action: bytes.Clone(h.action), digest: bytes.Clone(h.digest), token: bytes.Clone(token),
		target: bytes.Clone(h.targetHash), dependencies: bytes.Clone(h.dependencies), version: h.targetEpoch,
		context: &convergencePhaseContext{family: []byte(o.family), phase: []byte(phase), lineage: lineage, predecessor: bytes.Clone(h.receipt)}}
	if o.family == ConvergenceFamilyContinuation {
		t.version, t.target = h.sourceEpoch, bytes.Clone(h.sourceHash)
		_, deps, e := o.gate.VerifyCurrentEpoch(token, h.sourceEpoch)
		if e != nil {
			return none, e
		}
		t.dependencies = deps
	}
	return t, nil
}

func (o *NativeConvergenceRecordOwner) recoveryTransition(token []byte, phase string) (convergenceTransition, error) {
	var none convergenceTransition
	key, err := recoveryRecordKey(o.gate.codec, token)
	if err != nil {
		return none, err
	}
	raw, err := o.record(key)
	if err != nil {
		return none, err
	}
	h, err := decodeRecoveryHead(o.gate.codec, token, raw)
	if err != nil {
		return none, err
	}
	prior := map[string]string{}
	switch o.family {
	case ConvergenceFamilyCEB:
		prior["DRWAQuiescenceAck"] = "CLOSED"
	case ConvergenceFamilyRecoveryCEB:
		prior["PREPARED_ACK"], prior["CURRENT_ACK"] = "PREPARED", "CURRENT"
	case ConvergenceFamilyRebindFence:
		prior["FENCE_ACTIVATION_ACK"], prior["FENCE_CLEAR_ACK"] = "FENCED", "CLEARING"
	}
	if prior[phase] == "" || h.phase != prior[phase] {
		return none, ErrNativeConvergenceFamilyUnavailable
	}
	return convergenceTransition{action: bytes.Clone(h.action), digest: bytes.Clone(h.digest), token: bytes.Clone(token),
		target: bytes.Clone(h.targetHash), dependencies: bytes.Clone(h.dependencies), version: h.targetEpoch,
		context: &convergencePhaseContext{family: []byte(o.family), phase: []byte(phase), lineage: bytes.Clone(h.action), predecessor: bytes.Clone(h.receipt)}}, nil
}

var _ PhaseTransitionSource = (*nativeConvergencePhaseSource)(nil)
