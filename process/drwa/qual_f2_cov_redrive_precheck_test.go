package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// Delegate native serialization unchanged except for one injected failure.
// Neither the input nor the persisted records are modified.
type f2bCovMarshalFault struct {
	marshal.Marshalizer
	calls, failAt int
}

func (m *f2bCovMarshalFault) Marshal(obj interface{}) ([]byte, error) {
	m.calls++
	if m.calls == m.failAt {
		return nil, errors.New("injected native serialization failure")
	}
	return m.Marshalizer.Marshal(obj)
}

func TestQualF2ActivationRedriveRetentionEncodingFailure(t *testing.T) {
	r := sp238RetentionNew(t)
	require.NoError(t, r.origin.SetDependencyLimits(sp238AmpleRetention))
	r.activate()
	store := r.e.r.w.store
	budget := r.record()
	root, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()

	args := r.phase.args
	fault := &f2bCovMarshalFault{Marshalizer: args.Marshaller}
	args.Marshaller = fault
	phase, err := NewBootstrapReadinessOrigin(args)
	require.NoError(t, err)
	origin, err := NewActivationStateOrigin(phase, r.funding)
	require.NoError(t, err)
	require.NoError(t, origin.SetDependencyLimits(sp238AmpleRetention))

	// Measure admission's native encoding calls, then fail the first
	// encoding in the separate read-only retention decision.
	fault.calls = 0
	leg, err := origin.admit(&vmcommon.VMOutput{}, r.e.token, r.materials)
	require.NoError(t, err)
	require.NotEmpty(t, leg.references)
	fault.failAt, fault.calls = fault.calls+1, 0
	output := &vmcommon.VMOutput{}
	remaining, err := origin.Redrive(output, r.e.token, 1, r.materials, sp238ActivationTotal)
	require.ErrorIs(t, err, ErrActivationState)
	require.ErrorIs(t, err, errCurrentLocalDependency)
	require.Equal(t, fault.failAt, fault.calls)
	require.Zero(t, remaining)
	require.Empty(t, output.OutputAccounts)
	require.Equal(t, journal, store.JournalLen())
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, budget, r.record())

	// Once serialization recovers, the same legitimate redrive emits its
	// one leg without charging the already retained materials again.
	fault.failAt = 0
	remaining, err = origin.Redrive(output, r.e.token, 1, r.materials, sp238ActivationTotal)
	require.NoError(t, err)
	require.Positive(t, remaining)
	require.Len(t, sp232Transfers(output), 1)
	require.Equal(t, budget, r.record())
	for i, reference := range r.others() {
		require.Equal(t, r.materials[i], r.e.value(r.key(reference)))
	}
}

func TestQualF2ActivationPrecheckBeforeConfiguredEnforcement(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{entryArgs: func(e *sp238Entry, args *ArgsActivationIngress) {
		registration := args.Registration.args
		registration.EnableEpoch = e.r.w.header.Epoch + 1
		ingress, err := NewRegistrationIngress(registration)
		require.NoError(t, err)
		args.Registration = ingress
	}})
	seen := sp238EntryCapture(t, e)
	e.refused("activation before configured enforcement epoch")
	require.Len(t, *seen, 1)
	require.ErrorIs(t, (*seen)[0], ErrActivationIngress)
}

// Exercise the read-only precheck on a genuine signed activation inside the
// native lease. Every encoding of the otherwise-valid precheck is failed in
// turn; none may leave journal changes or return a usable activation plan.
func TestQualF2ActivationPrecheckSerializationFailuresAreReadOnly(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{})
	args := e.args
	registration := args.Registration.args
	fault := &f2bCovMarshalFault{Marshalizer: registration.Marshaller}
	registration.Marshaller = fault
	entry, err := NewRegistrationIngress(registration)
	require.NoError(t, err)
	args.Registration = entry
	g, err := NewActivationIngress(args)
	require.NoError(t, err)
	runs := 0
	e.r.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{
		vm.DRWAActivationFunction: func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
			runs++
			input := call.Input
			token, genesis, certificates, materials := input.Arguments[0], input.Arguments[1], input.Arguments[2], input.Arguments[3]
			admission, err := entry.AdmissionFor(call, token)
			require.NoError(t, err)
			domain := admission.domain
			admissions, approvals, err := entry.recordsOver(call.candidate.writer, call.Headers, domain)
			require.NoError(t, err)
			intent, _, err := admissions.codec.registeredToken(token)
			require.NoError(t, err)
			classes, err := CommittedActionClasses(call.Accounts, registration.Marshaller, registration.Hasher, registration.RecordBytes)
			require.NoError(t, err)
			classHost, err := newActivationClassHost(admissions.codec, domain, classes)
			require.NoError(t, err)
			actions, err := newGovernedActionRecordsWithSubjects(call.Accounts, call.Boundary, registration.Marshaller,
				registration.Hasher, registration.RecordBytes, domain, args.Total, args.Ordinary, args.Protected,
				classHost, call.Headers, actionClassSubjects(classes))
			require.NoError(t, err)
			host, err := newActivationCallHost(approvals, admissions, call.Headers, args.Coordinator,
				activationRoles{registration.AdmissionRole, registration.IndependentRole}, classes,
				scopedAuthorityLimits{members: uint64(registration.MaxMembers), proofs: uint64(len(activationSlots)),
					bytes: uint64(registration.RecordBytes), lifetime: HeaderMilliseconds(registration.MaxValidity)}, args.Synthetic)
			require.NoError(t, err)
			transition, err := args.Phase.transition(token)
			require.NoError(t, err)
			readiness, err := newConvergenceRecords(call.Accounts, call.Boundary, registration.Marshaller,
				registration.Hasher, registration.RecordBytes, int(args.Phase.args.Shards), args.Host)
			require.NoError(t, err)

			run := func() (*initialActivationPlan, error) {
				var plan *initialActivationPlan
				err := g.precheck(call, admission, admissions, actions, host, readiness, transition, intent,
					token, genesis, certificates, materials, &plan)
				return plan, err
			}
			journal := call.Accounts.JournalLen()
			root, err := call.Accounts.RootHash()
			require.NoError(t, err)
			fault.calls = 0
			plan, err := run()
			require.NoError(t, err)
			require.NotNil(t, plan)
			require.NotEmpty(t, plan.materials)
			require.Equal(t, journal, call.Accounts.JournalLen())
			count := fault.calls
			require.Positive(t, count)
			for at := 1; at <= count; at++ {
				fault.failAt, fault.calls = at, 0
				plan, err := run()
				require.Error(t, err, "encoding %d of %d", at, count)
				require.Nil(t, plan, "encoding %d", at)
				require.GreaterOrEqual(t, fault.calls, at)
				require.Equal(t, journal, call.Accounts.JournalLen(), "encoding %d", at)
				after, err := call.Accounts.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after, "encoding %d", at)
			}
			fault.failAt = 0
			return g.Operation()(call)
		},
	}}
	code, err := e.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, 1, runs)
	require.Equal(t, e.ceb.raw, e.value(append([]byte(currentLocalBodyPrefix), qualRecordFrame(e.token, qualA38U64(1))...)))
	phase := qualA38Split(e.value(e.phaseKey))
	require.Equal(t, "COMPLETE", string(phase[1]))
}
