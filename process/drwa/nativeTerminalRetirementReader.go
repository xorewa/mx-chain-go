package drwa

import (
	"bytes"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// terminalRetainedPlanSource decodes the exact payload of the native retained
// RETIRE_PROGRAM GAS and reads its current B5 validation premises. It must not
// accept a caller-supplied plan or infer one from a phase name. No production
// source or retirement plan wire format is selected by this component.
type terminalRetainedPlanSource interface {
	ReadRetainedTerminalPlan(token, action, gasPayload []byte) (terminalAdminPlan, terminalAdminPlanSource, ConvergenceBinding, error)
	IsInterfaceNil() bool
}

// NativeTerminalRetirementReader joins the retained plan and every canonical
// shard/metachain attestation before permitting the terminal phase. The seal
// and preparation phases have different owning predicates and remain closed.
type NativeTerminalRetirementReader struct {
	gas    *governedActionRecords
	roots  *rootLeafRecords
	plans  terminalRetainedPlanSource
	shards terminalReadbackSource
}

func newNativeTerminalRetirementReader(gas *governedActionRecords, roots *rootLeafRecords,
	plans terminalRetainedPlanSource, shards terminalReadbackSource) (*NativeTerminalRetirementReader, error) {
	if gas == nil || gas.codec == nil || roots == nil || roots.codec == nil ||
		gas.codec.state == nil || roots.codec.state == nil || gas.codec.state.accounts != roots.codec.state.accounts ||
		gas.retirement == nil || gas.retirement.gas != gas || gas.retirement.roots != roots ||
		check.IfNil(plans) || check.IfNil(shards) {
		return nil, ErrNativeConvergenceFamilyUnavailable
	}
	return &NativeTerminalRetirementReader{gas, roots, plans, shards}, nil
}

func (r *NativeTerminalRetirementReader) verify(b ConvergenceBinding) error {
	if r == nil || string(b.Phase) != "TERMINAL_ATTESTATION" {
		return ErrNativeConvergenceFamilyUnavailable
	}
	action, err := r.gas.readRetirementSingleton(b.Token, b.Action)
	if err != nil || action == nil || string(action.proposal.class) != "RETIRE_PROGRAM" ||
		action.status != "IN_PROGRESS" || !bytes.Equal(action.id, b.Action) || !bytes.Equal(action.digest, b.Digest) {
		return keepNodeLocalFault(err, ErrNativeConvergenceFamilyUnavailable)
	}
	plan, source, canonical, err := r.plans.ReadRetainedTerminalPlan(bytes.Clone(b.Token), bytes.Clone(b.Action), bytes.Clone(action.proposal.payload))
	if err != nil || !reflect.DeepEqual(canonical, b) || plan.validate(source) != nil || !bytes.Equal(plan.token, b.Token) ||
		!bytes.Equal(plan.cebHash, b.Target) || plan.cebEpoch != b.Version {
		return ErrNativeConvergenceFamilyUnavailable
	}
	head, err := r.shards.ReadCurrentTerminalHead(bytes.Clone(b.Token))
	if err != nil || !terminalHeadValid(head, b.Token) || head.family != plan.family || head.profile != plan.profile ||
		!bytes.Equal(head.semanticsHash, plan.semanticsHash) || !bytes.Equal(head.binding.Action, b.Action) ||
		!bytes.Equal(head.binding.CEBHash, plan.cebHash) || head.binding.CEBEpoch != plan.cebEpoch {
		return ErrNativeConvergenceFamilyUnavailable
	}
	evidence, err := readTerminalEvidence(r.roots, r.shards, b.Token)
	if err != nil || !bytes.Equal(evidence.binding.Action, b.Action) ||
		!bytes.Equal(evidence.binding.CEBHash, plan.cebHash) || evidence.binding.CEBEpoch != plan.cebEpoch ||
		!bytes.Equal(evidence.semanticsHash, plan.semanticsHash) {
		return ErrNativeConvergenceFamilyUnavailable
	}
	return nil
}
