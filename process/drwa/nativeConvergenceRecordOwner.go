package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"

	"github.com/multiversx/mx-chain-go/state"
)

// ErrNativeConvergenceFamilyUnavailable means that the native producer of a
// defined family has not supplied an authoritative record in this state.
var ErrNativeConvergenceFamilyUnavailable = errors.New("DRWA native convergence family source unavailable")

// NativeConvergenceRecordOwner reads the existing metachain requalification
// and recovery heads through the same local CEB gate used by the lifecycle
// origin. It never creates a head or accepts caller-supplied predecessor state.
// Root succession and retirement require their own selected native producers;
// their installed slots remain closed until those producers are available.
type NativeConvergenceRecordOwner struct {
	family     string
	gate       *LocalDependencyGate
	shards     uint32
	root       *RootNativeWriter
	retirement *NativeTerminalRetirementReader
}

func NewNativeConvergenceRecordOwner(family string, gate *LocalDependencyGate, shards uint32) (*NativeConvergenceRecordOwner, error) {
	if gate == nil || gate.codec == nil || gate.current == nil {
		return nil, ErrNativeConvergenceFamilyUnavailable
	}
	switch family {
	case ConvergenceFamilyCEB, ConvergenceFamilyContinuation, ConvergenceFamilyRecoveryCEB,
		ConvergenceFamilyRebindFence, ConvergenceFamilyRoot, ConvergenceFamilyRetirement:
	default:
		return nil, ErrNativeConvergenceFamilyUnavailable
	}
	return &NativeConvergenceRecordOwner{family: family, gate: gate, shards: shards}, nil
}

func (o *NativeConvergenceRecordOwner) IsInterfaceNil() bool { return o == nil }

// BindAuthenticatedRootWriter installs the root family's original native
// writer. Its selected source must be X54's authenticated selected-history
// adapter, wrapped by the canonical ACK source. No other selected source can
// authorize a root phase, even if it returns identical bytes.
func (o *NativeConvergenceRecordOwner) BindAuthenticatedRootWriter(w *RootNativeWriter) error {
	if o == nil || o.family != ConvergenceFamilyRoot || o.root != nil || w == nil ||
		w.codec == nil || w.codec.state == nil || w.codec.state.accounts != o.gate.codec.state.accounts ||
		w.boundary == nil {
		return ErrNativeConvergenceFamilyUnavailable
	}
	member := false
	for _, store := range w.boundary.stores {
		member = member || store == o.gate.codec.state.accounts
	}
	ack, ok := w.source.(*RootCanonicalAckSource)
	if !member || !ok || ack == nil {
		return ErrNativeConvergenceFamilyUnavailable
	}
	selected, ok := ack.selected.(*RootNativeAuthenticatedSource)
	if !ok || selected == nil || selected.prior == nil || selected.prior.codec == nil ||
		selected.prior.codec.state == nil || selected.prior.codec.state.accounts != o.gate.codec.state.accounts {
		return ErrNativeConvergenceFamilyUnavailable
	}
	o.root = w
	return nil
}

// BindTerminalRetirementReader is a one-time handoff from the original native
// GAS/retirement owner. No source is installed by default.
func (o *NativeConvergenceRecordOwner) BindTerminalRetirementReader(r *NativeTerminalRetirementReader) error {
	if o == nil || o.family != ConvergenceFamilyRetirement || o.retirement != nil || r == nil ||
		r.gas == nil || r.gas.codec == nil || r.gas.codec.state == nil ||
		r.gas.codec.state.accounts != o.gate.codec.state.accounts {
		return ErrNativeConvergenceFamilyUnavailable
	}
	o.retirement = r
	return nil
}

func (o *NativeConvergenceRecordOwner) VerifyTransition(b ConvergenceBinding) error {
	if o == nil || o.shards == 0 || string(b.Family) != o.family ||
		!(o.family == ConvergenceFamilyCEB && string(b.Phase) == "REQUALIFICATION_ADMIN" && canonicalShardSubset(b.Shards, o.shards) ||
			completeShardSet(b.Shards, o.shards)) ||
		len(b.Action) != o.gate.codec.hasher.Size() || len(b.Digest) != o.gate.codec.hasher.Size() {
		return ErrNativeConvergenceFamilyUnavailable
	}
	legacy := o.family == ConvergenceFamilyCEB && string(b.Phase) == "CURRENT_ACK"
	if legacy && (len(b.Predecessor) != 0 || len(b.Lineage) != 0) ||
		!legacy && len(b.Predecessor) != o.gate.codec.hasher.Size() {
		return ErrNativeConvergenceFamilyUnavailable
	}
	ids := make([][]byte, len(b.Shards))
	for i, shard := range b.Shards {
		ids[i] = binary.BigEndian.AppendUint32(nil, shard)
	}
	set, err := o.gate.codec.frame(ids...)
	if err != nil || !bytes.Equal(b.RequiredSet, o.gate.codec.hasher.Compute(string(set))) {
		return ErrNativeConvergenceFamilyUnavailable
	}
	return verifyReadOnlyNativeState([]state.AccountsAdapter{o.gate.codec.state.accounts}, func() error {
		switch o.family {
		case ConvergenceFamilyCEB, ConvergenceFamilyContinuation:
			requalificationErr := o.verifyRequalification(b)
			if requalificationErr == nil {
				return nil
			}
			// A read fault of this node is never a reason to try the
			// recovery reading of the same step.
			if !deterministicCause(requalificationErr) {
				return keepNodeLocalFault(requalificationErr, ErrNativeConvergenceFamilyUnavailable)
			}
			if o.family == ConvergenceFamilyCEB && string(b.Phase) == "DRWAQuiescenceAck" {
				return o.verifyRecovery(b)
			}
		case ConvergenceFamilyRecoveryCEB, ConvergenceFamilyRebindFence:
			return o.verifyRecovery(b)
		case ConvergenceFamilyRoot:
			return o.verifyRoot(b)
		case ConvergenceFamilyRetirement:
			return o.retirement.verify(b)
		}
		return ErrNativeConvergenceFamilyUnavailable
	}, ErrNativeConvergenceFamilyUnavailable)
}

// An admin step may address its exact ACK_SET subset. The producing
// requalification plan commits that set; all other family phases require the
// complete execution-shard set. This check excludes duplicate, unordered and
// out-of-range members before the plan is read.
func canonicalShardSubset(shards []uint32, configured uint32) bool {
	if len(shards) == 0 || uint64(len(shards)) > uint64(configured) {
		return false
	}
	for i, shard := range shards {
		if shard >= configured || i > 0 && shard <= shards[i-1] {
			return false
		}
	}
	return true
}

func (o *NativeConvergenceRecordOwner) verifyRoot(b ConvergenceBinding) error {
	if o.root == nil {
		return ErrNativeConvergenceFamilyUnavailable
	}
	phase := map[string]RootFencePhase{
		"ROOT_FENCE_ACK":        RootFenceDisseminating,
		"ROOT_TARGET_READY_ACK": RootFenceTargetReadiness,
		"ROOT_CURRENT_ACK":      RootFenceCurrentConvergence,
		"ROOT_FENCE_CLEAR_ACK":  RootFenceClearConvergence,
	}[string(b.Phase)]
	if phase == 0 {
		return ErrNativeConvergenceFamilyUnavailable
	}
	selected, err := o.root.source.ReadSelectedRoot()
	if err != nil || len(selected.Shards) != int(o.shards) {
		return keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	}
	canonical, err := decodeConvergenceBinding(o.gate.codec, selected.PhaseBindings[int(phase-RootFenceDisseminating)])
	if err != nil || !reflect.DeepEqual(*canonical, b) {
		return ErrNativeConvergenceFamilyUnavailable
	}
	progress, err := o.root.ReadProgress()
	if err != nil || progress.Phase != phase || !bytes.Equal(progress.TransitionID, selected.TransitionID) {
		return keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	}
	return nil
}

func (o *NativeConvergenceRecordOwner) record(key []byte) ([]byte, error) {
	account, err := o.gate.codec.state.systemAccount()
	if err != nil {
		return nil, keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	}
	raw, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	} else if len(raw) == 0 {
		return nil, ErrNativeConvergenceFamilyUnavailable
	}
	return raw, nil
}

func (o *NativeConvergenceRecordOwner) verifyRequalification(b ConvergenceBinding) error {
	c := o.gate.codec
	key, err := requalificationRecordKey(c, b.Token)
	if err != nil {
		return ErrNativeConvergenceFamilyUnavailable
	}
	raw, err := o.record(key)
	if err != nil {
		return err
	}
	h, err := decodeRequalificationHead(c, raw, b.Token)
	if err != nil || !bytes.Equal(b.Action, h.action) || !bytes.Equal(b.Digest, h.digest) ||
		!(o.family == ConvergenceFamilyCEB && string(b.Phase) == "CURRENT_ACK") && !bytes.Equal(b.Predecessor, h.receipt) {
		return ErrNativeConvergenceFamilyUnavailable
	}
	account, err := c.state.systemAccount()
	if err != nil {
		return keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	}
	epoch, lifecycle, _, err := lifecycleSealRead(c, account, b.Token)
	if err != nil || epoch != h.sourceEpoch || lifecycle != "REQUALIFYING" {
		return keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	}
	if err = verifyInactiveRecoveryAt(c, o.gate.current, []state.AccountsAdapter{c.state.accounts}, b.Token, h.sourceEpoch, h.sourceHash); err != nil {
		return keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	}
	prior := map[string]string{
		"CLOSURE_ACK": "CLOSING", "DRWAQuiescenceAck": "CLOSED", "ADMIN_QUIESCENCE_ACK": "PREPARED",
		"PREPARED_ACK": "ADMIN_DRAINED", "CURRENT_ACK": "READY", "REQUALIFICATION_ADMIN": "PREPARED",
	}
	if o.family == ConvergenceFamilyContinuation {
		prior = map[string]string{"cancellation-fence": "CANCELLED", "CLOSURE_ACK": "CANCEL_FENCED",
			"DRWAQuiescenceAck": "CANCEL_CLOSED", "CURRENT_ACK": "CANCEL_DRAINED"}
	}
	adminStep := string(b.Phase) == "REQUALIFICATION_ADMIN" && o.family == ConvergenceFamilyCEB
	if adminStep {
		plan, err := decodeRequalificationPlan(c, h.payload)
		if err != nil || h.step >= uint64(len(plan.steps)) || !bytes.Equal(b.RequiredSet, plan.steps[h.step].ackSet) {
			return ErrNativeConvergenceFamilyUnavailable
		}
	}
	if o.family == ConvergenceFamilyCEB && string(b.Phase) == "ADMIN_QUIESCENCE_ACK" {
		plan, err := decodeRequalificationPlan(c, h.payload)
		if err != nil || h.step != uint64(len(plan.steps)) {
			return ErrNativeConvergenceFamilyUnavailable
		}
	}
	if prior[string(b.Phase)] == "" || prior[string(b.Phase)] != h.phase {
		return ErrNativeConvergenceFamilyUnavailable
	}
	if o.family == ConvergenceFamilyContinuation {
		hash, deps, err := o.gate.VerifyCurrentEpoch(b.Token, h.sourceEpoch)
		if err != nil || !bytes.Equal(hash, h.sourceHash) || b.Version != h.sourceEpoch ||
			!bytes.Equal(b.Target, hash) || !bytes.Equal(b.Dependencies, deps) {
			return keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
		}
	} else {
		hash, _, err := o.gate.VerifyCurrentEpoch(b.Token, h.sourceEpoch)
		if err != nil || !bytes.Equal(hash, h.sourceHash) || b.Version != h.targetEpoch ||
			!bytes.Equal(b.Target, h.targetHash) || !bytes.Equal(b.Dependencies, h.dependencies) {
			return keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
		}
	}
	if o.family == ConvergenceFamilyCEB && string(b.Phase) == "CURRENT_ACK" {
		if len(b.Lineage) != 0 || len(b.Predecessor) != 0 {
			return ErrNativeConvergenceFamilyUnavailable
		}
		return nil
	}
	lineage, err := c.frame(h.action, binary.BigEndian.AppendUint64(nil, h.generation))
	if err != nil {
		return ErrNativeConvergenceFamilyUnavailable
	}
	if adminStep {
		lineage, err = c.frame(lineage, binary.BigEndian.AppendUint64(nil, h.step))
	}
	if err != nil || !bytes.Equal(b.Lineage, lineage) {
		return ErrNativeConvergenceFamilyUnavailable
	}
	return nil
}

func (o *NativeConvergenceRecordOwner) verifyRecovery(b ConvergenceBinding) error {
	c := o.gate.codec
	key, err := recoveryRecordKey(c, b.Token)
	if err != nil {
		return ErrNativeConvergenceFamilyUnavailable
	}
	raw, err := o.record(key)
	if err != nil {
		return err
	}
	h, err := decodeRecoveryHead(c, b.Token, raw)
	account, accountErr := c.state.systemAccount()
	if accountErr != nil {
		return keepNodeLocalFault(accountErr, ErrNativeConvergenceFamilyUnavailable)
	}
	epoch, lifecycle, _, lifecycleErr := lifecycleSealRead(c, account, b.Token)
	wantLifecycle := "REQUALIFYING"
	if h.sourceLRC == "WIND_DOWN" || h.sourceLRC == "WIND_DOWN_SEALED" {
		wantLifecycle = h.sourceLRC
	}
	currentEpoch, currentHash := h.current()
	hash, _, currentErr := o.gate.VerifyCurrentEpoch(b.Token, currentEpoch)
	if lifecycleErr != nil || currentErr != nil {
		// A read of this node's state keeps its class (Round 57).
		return keepNodeLocalFault(errors.Join(lifecycleErr, currentErr), ErrNativeConvergenceFamilyUnavailable)
	}
	if err != nil || !bytes.Equal(b.Action, h.action) || !bytes.Equal(b.Digest, h.digest) ||
		!bytes.Equal(b.Predecessor, h.receipt) || !bytes.Equal(b.Lineage, h.action) ||
		b.Version != h.targetEpoch || !bytes.Equal(b.Target, h.targetHash) || !bytes.Equal(b.Dependencies, h.dependencies) ||
		!bytes.Equal(hash, currentHash) || epoch != currentEpoch || lifecycle != wantLifecycle {
		return ErrNativeConvergenceFamilyUnavailable
	}
	prior := map[string]string{}
	switch o.family {
	case ConvergenceFamilyCEB:
		prior["DRWAQuiescenceAck"] = "CLOSED"
	case ConvergenceFamilyRecoveryCEB:
		prior["PREPARED_ACK"] = "PREPARED"
		prior["CURRENT_ACK"] = "CURRENT"
	case ConvergenceFamilyRebindFence:
		prior["FENCE_ACTIVATION_ACK"] = "FENCED"
		prior["FENCE_CLEAR_ACK"] = "CLEARING"
	}
	if prior[string(b.Phase)] != h.phase {
		return ErrNativeConvergenceFamilyUnavailable
	}
	return nil
}
