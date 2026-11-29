package drwa

import (
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// sp238HIssued is a header-time source that issues a context: the state of a
// block the node has evaluated, for tests that call the drivers directly.
type sp238HIssued struct{ err error }

func (s sp238HIssued) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &HeaderTimeContext{}, nil
}
func (s sp238HIssued) IsInterfaceNil() bool                      { return false }
func (s sp238HIssued) GetAccountsAdapter() state.AccountsAdapter { return nil }

// Owner decision 77 rule A, the dimension "no header context" (DEFECTS item
// 28; K.13 P07: "Only under the joint predicate can protected consumer
// become eligible; ordinary path remains upstream") for this lane's five
// driver operations. They are not lease-bound: they reach the node through
// the system contract's endpoint by the content of any account's
// transaction. The world is the one in which the exact replication of the
// bootstrap state SUCCEEDS (the token is registered and ready). With no
// header context issued - the joined world's hook has no per-header
// predicate, so the state used is an ended evaluation, as in Lane E's sweep
// of the registration's drivers; a driver cannot tell the cause - every
// exact-shaped call of each of the five through the real processor is a user
// error: no processor error, never the fatal class, nothing handed on to a
// shard, no shard credited.
func TestQualSP238NoPhaseDriverWithoutAHeaderContextEndsInTheFatalClass(t *testing.T) {
	build := func() (*sp238Joined, map[string][]string) {
		j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
		w, c := j.e.r.w, j.chain
		w.confirmEpoch()
		require.NoError(t, InstallMetachainCarrierNames(w.builtIns))
		drivers, err := NewPhaseDrivers(c.origin, c.presenter)
		require.NoError(t, err)
		require.NoError(t, drivers.SetHeaderTimeSource(w.hook))
		require.NoError(t, drivers.SetAcknowledgePrice(sp238AcknowledgePrice))
		extensions := &dispatchExtensions{drivers: map[string]DriverOperation{}, outcomes: map[string]CarrierOutcomeReader{}}
		for _, name := range PhaseDriverFunctionNames() {
			extensions.drivers[name] = drivers.Drive
		}
		w.candidate.extensions = extensions
		token := hexEncode(j.e.token)
		phase := hexEncode([]byte(ConvergenceFamilyBootstrap)) + "@" + hexEncode([]byte(bootstrapReadinessPhase)) + "@" + token + "@00000000@" +
			hexEncode(qualA38Hash([]byte("an executed header"))) + "@" + hexEncode([]byte("evidence")) + "@00@01@02@03@04"
		return j, map[string][]string{
			BootstrapStateReplicateFunctionName:  {"@" + token},
			BootstrapStateRedriveFunctionName:    {"@" + token + "@00000001", "@" + token + "@00000000"},
			PhaseAcknowledgeFunctionName:         {"@" + phase},
			ActivationStateReplicateFunctionName: {"@" + token, "@" + token + "@" + hexEncode([]byte("material"))},
			ActivationStateRedriveFunctionName:   {"@" + token + "@00000001"},
		}
	}
	functions := PhaseDriverFunctionNames()
	require.Len(t, functions, 5)

	// The control: with a context issued, the exact replication succeeds.
	j, shapes := build()
	require.Len(t, shapes, len(functions))
	_, err := j.e.r.w.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	code, runErr := j.driveRaw(t, BootstrapStateReplicateFunctionName+shapes[BootstrapStateReplicateFunctionName][0], 0)
	require.NoError(t, runErr)
	require.Equal(t, vmcommon.Ok, code)

	// No context issued.
	j, shapes = build()
	w := j.e.r.w
	w.end()
	_, err = w.hook.EvaluatedHeaderTimeContext()
	require.ErrorIs(t, err, ErrInactiveHeaderTime)
	swept := 0
	for _, function := range functions {
		for _, arguments := range shapes[function] {
			data := function + arguments
			sent := len(w.results())
			code, runErr = j.driveRaw(t, data, 0)
			require.NoError(t, runErr, data)
			require.False(t, errors.Is(runErr, vm.ErrDRWAExecution), data)
			require.Equal(t, vmcommon.UserError, code, data)
			for _, result := range w.results()[sent:] {
				require.NotContains(t, string(result.GetData()), "DRWA", data)
			}
			swept++
		}
	}
	require.Equal(t, 7, swept)
	status, credited := j.chain.status()
	require.Equal(t, "PENDING", status)
	require.Zero(t, credited)
}

// The check itself, per driver, on the drivers directly: without a source
// every operation is refused; the source is given once and is never nil; with
// a source that issues no context each of the five is refused with the
// drivers' own error joined with the source's reason (the inactive answer,
// and the before-enforcement cause where the source names it), before
// anything is read - the store's journal is untouched and the output is nil.
func TestQualSP238EveryPhaseDriverIsRefusedWithoutAHeaderContext(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	w, c := j.e.r.w, j.chain
	drivers, err := NewPhaseDrivers(c.origin, c.presenter)
	require.NoError(t, err)
	require.NoError(t, drivers.SetAcknowledgePrice(sp238AcknowledgePrice))
	calls := map[string][][]byte{
		BootstrapStateReplicateFunctionName: {j.e.token},
		BootstrapStateRedriveFunctionName:   {j.e.token, {0, 0, 0, 1}},
		PhaseAcknowledgeFunctionName: {[]byte(ConvergenceFamilyBootstrap), []byte(bootstrapReadinessPhase), j.e.token, {0, 0, 0, 0},
			qualA38Hash([]byte("an executed header")), []byte("evidence")},
		ActivationStateReplicateFunctionName: {j.e.token},
		ActivationStateRedriveFunctionName:   {j.e.token, {0, 0, 0, 1}},
	}
	require.Len(t, calls, len(PhaseDriverFunctionNames()))
	refused := func(label string, reasons ...error) {
		for _, function := range PhaseDriverFunctionNames() {
			journal := w.store.JournalLen()
			output, remaining, driveErr := drivers.Drive(sp238Call(function, calls[function]...), 1<<40)
			require.ErrorIs(t, driveErr, ErrPhaseDriver, "%s, %s", label, function)
			for _, reason := range reasons {
				require.ErrorIs(t, driveErr, reason, "%s, %s", label, function)
			}
			require.False(t, errors.Is(driveErr, vm.ErrDRWAExecution), "%s, %s", label, function)
			require.Nil(t, output, "%s, %s", label, function)
			require.Zero(t, remaining, "%s, %s", label, function)
			require.Equal(t, journal, w.store.JournalLen(), "%s, %s: nothing written", label, function)
		}
	}
	refused("no source")
	var none *sp238HSwitched
	require.ErrorIs(t, drivers.SetHeaderTimeSource(nil), ErrPhaseDriver)
	require.ErrorIs(t, drivers.SetHeaderTimeSource(HeaderTimeSource(none)), ErrPhaseDriver)
	require.ErrorIs(t, (*PhaseDrivers)(nil).SetHeaderTimeSource(sp238HIssued{}), ErrPhaseDriver)
	source := &sp238HSwitched{err: ErrInactiveHeaderTime}
	require.NoError(t, drivers.SetHeaderTimeSource(source))
	require.ErrorIs(t, drivers.SetHeaderTimeSource(sp238HIssued{}), ErrPhaseDriver, "once only")
	refused("an inactive source", ErrInactiveHeaderTime)
	source.err = ErrHeaderTimeBeforeEnforcement
	refused("a block before enforcement", ErrInactiveHeaderTime, ErrHeaderTimeBeforeEnforcement)
	source.err = ErrUnavailableHeaderTime
	refused("unavailable milliseconds", ErrUnavailableHeaderTime)
	// With a context issued the check lets the operation through: the exact
	// replication is admitted on the same drivers.
	source.err = nil
	output, _, err := drivers.Drive(sp238Call(BootstrapStateReplicateFunctionName, j.e.token), 1<<40)
	require.NoError(t, err)
	require.NotNil(t, output)
}

type sp238HSwitched struct{ err error }

func (s *sp238HSwitched) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &HeaderTimeContext{}, nil
}
func (s *sp238HSwitched) IsInterfaceNil() bool                      { return s == nil }
func (s *sp238HSwitched) GetAccountsAdapter() state.AccountsAdapter { return nil }
