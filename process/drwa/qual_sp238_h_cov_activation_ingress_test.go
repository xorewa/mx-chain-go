package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// An activation entry whose governed-action capacities do not add up (the
// ordinary and protected capacities are each non-zero, as the entry's
// construction requires, but their sum is not the total): the token's active
// governed-action set cannot be built (D03), so every activation through it
// is an ordinary denial and nothing of an activation is written.
func TestQualSP238ActivationThroughAnEntryWhoseCapacitiesDoNotAddUpIsADenial(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{entryArgs: func(_ *sp238Entry, args *ArgsActivationIngress) {
		args.Total = args.Ordinary + args.Protected + 1
	}})
	seen := sp238EntryCapture(t, e)
	e.refused("ordinary + protected below the total")
	sp238EntryRefusedBy(t, *seen, errGovernedActionRecord, "below the total")
	over := sp238EntryNew(t, &sp238Entry{entryArgs: func(_ *sp238Entry, args *ArgsActivationIngress) {
		args.Total = args.Ordinary + args.Protected - 1
	}})
	overSeen := sp238EntryCapture(t, over)
	over.refused("ordinary + protected above the total")
	sp238EntryRefusedBy(t, *overSeen, errGovernedActionRecord, "above the total")
}

// A phase definition over the node's own store whose shard count is beyond
// what the registration ingress's record bound can carry (each shard's entry
// of the phase record takes at least six bytes): the readiness records of the
// call cannot be built, so the activation is an ordinary denial and nothing
// of an activation is written. (The phase origin admits the count under its
// own, larger record bound; the entry checks it against the registration's.)
func TestQualSP238ActivationWithAPhaseOfMoreShardsThanTheRecordBoundCarriesIsADenial(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{entryArgs: func(e *sp238Entry, args *ArgsActivationIngress) {
		phase, err := NewBootstrapReadinessOrigin(ArgsBootstrapReadinessOrigin{Accounts: e.r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{},
			Hasher: blake2b.NewBlake2b(), RecordBytes: 8192, FieldBytes: 2048, RoleBytes: 64, MaxMembers: 8, Shards: 4096/6 + 1})
		require.NoError(t, err)
		args.Phase = phase
		// Match the actual native geometry and replication owner; keep
		// this test about the distinct registration record bound.
		args.Coordinator, err = sharding.NewMultiShardCoordinator(phase.args.Shards, core.MetachainShardId)
		require.NoError(t, err)
		args.Replication, err = NewActivationStateOrigin(phase, args.Replication.funding)
		require.NoError(t, err)
		require.NoError(t, args.Replication.SetDependencyLimits(sp223Ample()))
	}})
	seen := sp238EntryCapture(t, e)
	e.refused("a phase of more shards than the record bound carries")
	sp238EntryRefusedBy(t, *seen, errConvergence, "the readiness records of the call")
}

// precheck reads the block's header time first; a context that is not the
// metachain's evaluated header time is refused before anything else is read
// (reached only by a direct call: through the processor the lease refuses a
// call outside the evaluated header time first, measured).
func TestQualSP238ActivationPrecheckRefusesATimeContextThatIsNotTheMetachains(t *testing.T) {
	g := &ActivationIngress{}
	err := g.precheck(LeaseOperationCall{Context: &HeaderTimeContext{}}, nil, &scopedAdmissionRecords{}, nil, nil, nil, convergenceTransition{}, nil, nil, nil, nil, nil, nil)
	require.ErrorIs(t, err, errScopedAdmission)
}

// sp238EntryCapture re-registers the entry's activation operation so that the
// test sees the error the operation returned (the processor turns every
// denial into a user error without it).
func sp238EntryCapture(t *testing.T, e *sp238Entry) *[]error {
	t.Helper()
	activation, err := NewActivationIngress(e.args)
	require.NoError(t, err)
	operation := activation.Operation()
	seen := &[]error{}
	e.r.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{vm.DRWAActivationFunction: func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
		output, opErr := operation(call)
		*seen = append(*seen, opErr)
		return output, opErr
	}}}
	return seen
}

// sp238EntryRefusedBy: the activation operation ran once and refused with the
// entry's own refusal carrying the cause.
func sp238EntryRefusedBy(t *testing.T, seen []error, cause error, label string) {
	t.Helper()
	require.Len(t, seen, 1, label)
	require.ErrorIs(t, seen[0], ErrActivationIngress, label)
	require.ErrorIs(t, seen[0], cause, label)
}
