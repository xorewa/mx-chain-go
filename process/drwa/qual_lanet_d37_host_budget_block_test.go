package drwa

import (
	"encoding/json"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// Lane T, DEFECTS item 37 at block level, and a per-cause reading of Lane E's
// entry-77 phase sweep (TestQualSP238SweepAPhaseThatCannotBeFormedNeverFailsTheMiniblock).
// Tests only. The world is Lane T's block world (qual_lanet_lease_miniblock_test.go)
// with the product's convergence host and bootstrap readiness owner installed on
// the world's ingress (sp238RealHostWith), as Lane E's sweep installs them.

// lanetD37Block is the block world whose miniblock holds the world's
// registration, then the ordinary transferOwnership; host, when set,
// completes the installed ingress before the block is built.
func lanetD37Block(t *testing.T, change func(r *sp238Registration, accounts state.AccountsAdapter), host func(r *sp238Registration)) *lanetBlock {
	t.Helper()
	after := []func(r *sp238Registration){}
	if host != nil {
		after = append(after, host)
	}
	return lanetBlockBuildSeeded(t, func(b *lanetBlock) {
		w := b.bw.w
		b.entries = append(b.entries, lanetBlockEntry{"1 registration", w.tx, w.receipt, w.hash})
	}, nil, change, after...)
}

// lanetD37Limits are Lane E's five host limit sets of DEFECTS item 37
// (TestQualSP238AHostBudgetThatCannotHoldThePhaseIsAnOrdinaryDenial).
var lanetD37Limits = map[string]RegistrationResourceLimits{
	"64 retained bytes":           {Records: 1000, RetainedBytes: 64, NewRecordsPerEpoch: 100},
	"600 retained bytes":          {Records: 1000, RetainedBytes: 600, NewRecordsPerEpoch: 100},
	"one record":                  {Records: 1, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100},
	"two records":                 {Records: 2, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100},
	"one new record in the epoch": {Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 1},
}

func lanetD37Host(t *testing.T, limits RegistrationResourceLimits) func(r *sp238Registration) {
	return func(r *sp238Registration) { sp238RealHostWith(t, r, r.w.candidate.ingress, limits) }
}

func lanetD37Labels[V any](m map[string]V) []string {
	labels := make([]string, 0, len(m))
	for label := range m {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	return labels
}

// DEFECTS item 37, corrected. Lane T wrote the two tests below as
// MEASUREMENTS OF A DEFECT and they pinned it at 00a2e0518c: the fatal class
// vm.ErrDRWAExecution, index -1, the ordinary transaction not executed. Lane
// E moved them to the corrected behaviour in the commit that corrects the
// defect (owner entry 77, rule A): an ordinary denial.
//
// The world's well-formed registration as the FIRST transaction of a
// destination miniblock, then the ordinary transferOwnership, on a metachain
// whose ingress has the product's convergence host with limits that cannot
// hold the token's readiness phase. The request's read-only check now asks
// the host for everything the registration's journal will retain and refuses
// (the ingress's error with the budget's cause). ProcessMiniBlock at both
// attempts (the accounts reverted between): no processing error, never the
// fatal class, the whole miniblock processed, the intent OPEN, nothing
// registered, and the ordinary transaction executed. Control: ample limits
// register the token and the ordinary transaction executes.
func TestQualLanetD37AHostBudgetThatCannotHoldThePhaseIsADenialInTheMiniblock(t *testing.T) {
	control := lanetD37Block(t, nil, lanetD37Host(t, RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}))
	snapshot := control.bw.w.store.JournalLen()
	for attempt := 1; attempt <= 2; attempt++ {
		res := control.run(t, attempt)
		require.Empty(t, res.Err, "control attempt %d", attempt)
		require.Equal(t, 1, res.Index, "control attempt %d", attempt)
		require.Equal(t, "CONSUMED", res.IntentStatus, "control attempt %d", attempt)
		require.Equal(t, uint64(1), res.RegistryCount, "control attempt %d", attempt)
		require.Equal(t, "successor (transferOwnership executed)", res.AAAOwner, "control attempt %d", attempt)
		require.NoError(t, control.bw.w.store.RevertToSnapshot(snapshot))
	}

	for _, label := range lanetD37Labels(lanetD37Limits) {
		b := lanetD37Block(t, nil, lanetD37Host(t, lanetD37Limits[label]))
		request, requestErr := b.r.w.candidate.ingress.request(sp238DirectLease(t, b.r), sp238DirectInput(t, b.r))
		require.Nil(t, request, label)
		require.ErrorIs(t, requestErr, ErrRegistrationIngress, "%s: the request's read-only check asks the host", label)
		require.ErrorIs(t, requestErr, errScopedAdmission, label)
		w := b.bw.w
		snapshot := w.store.JournalLen()
		for attempt := 1; attempt <= 2; attempt++ {
			res := b.run(t, attempt)
			out, _ := json.Marshal(res)
			t.Logf("LANET_D37_MINIBLOCK %q %s", label, out)
			require.Empty(t, res.Err, "%s attempt %d", label, attempt)
			require.False(t, res.IsDRWA, "%s attempt %d: never the fatal class", label, attempt)
			require.Equal(t, 1, res.Index, "%s attempt %d: the whole miniblock", label, attempt)
			require.Equal(t, "OPEN", res.IntentStatus, "%s attempt %d", label, attempt)
			require.Zero(t, res.RegistryCount, "%s attempt %d", label, attempt)
			require.Equal(t, "successor (transferOwnership executed)", res.AAAOwner, "%s attempt %d: the ordinary transaction executes", label, attempt)
			require.NoError(t, w.store.RevertToSnapshot(snapshot))
		}
	}
}

// DEFECTS item 37, corrected, at the transaction coordinator
// (TestQualLanetCoordinatorPaths' construction): the proposer's
// CreateMbsAndProcessCrossShardTransactionsDstMe twice without a revert, and
// the validator's ProcessBlockTransaction twice from the pre-miniblock
// accounts. Both paths, both attempts: a denial - no error, the intent OPEN,
// nothing registered, the ordinary transaction executed, the miniblock
// returned to the proposer. (Pinned as the fatal class at 00a2e0518c.)
// Control: ample limits.
func TestQualLanetD37AHostBudgetThatCannotHoldThePhaseIsADenialAtTheCoordinator(t *testing.T) {
	ample := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	lanetCoordinatorPinned(t, lanetCoordinatorRun(t, "D37 control (ample host limits)", func() (*lanetBlock, func()) {
		return lanetD37Block(t, nil, lanetD37Host(t, ample)), nil
	}), lanetCoordinatorOK, "")
	for _, label := range lanetD37Labels(lanetD37Limits) {
		limits := lanetD37Limits[label]
		lanetCoordinatorPinned(t, lanetCoordinatorRun(t, "D37 "+label, func() (*lanetBlock, func()) {
			return lanetD37Block(t, nil, lanetD37Host(t, limits)), nil
		}), lanetCoordinatorDenied, "")
	}
}

// Lane T's reading of Lane E's entry-77 phase sweep, cause by cause. The
// sweep counts denials and registrations over all its causes together; here
// each of its five content causes (sp238PhaseCauses) is pinned on its own,
// with the product host installed and without it, by the request's
// read-only check and by the miniblock at both attempts:
//   - the admission set named twice or three times: refused by the request
//     WITH the host (errCurrentLocalDependency, the phase cannot be formed)
//     and denied in the miniblock; WITHOUT the host the request accepts it
//     and the miniblock registers the token. So the host is installed where
//     the sweep says and is what refuses these two causes.
//   - the other three (the Program Administration set named twice, a set
//     whose listed hash is another set's, a set body that is no authority
//     body): refused by the request with errInvalidRegistrationRecord and
//     denied in the miniblock, with the host and without it alike - an
//     earlier check refuses them; the host's phase formation is not reached.
//
// In every denial the ordinary transaction after it executes (its state is
// read back: AAA-abcdef's owner is the successor).
func TestQualLanetD37SweepCausesOneByOne(t *testing.T) {
	hostRefused := map[string]bool{"the admission set named twice": true, "the admission set named three times": true}
	causes := sp238PhaseCauses(t)
	require.Len(t, causes, 5)
	for _, label := range lanetD37Labels(causes) {
		cause := causes[label]
		change := func(r *sp238Registration, accounts state.AccountsAdapter) {
			cause(r, accounts)
			sp238Resign(t, r)
		}
		for _, withHost := range []bool{true, false} {
			var host func(r *sp238Registration)
			if withHost {
				host = func(r *sp238Registration) { sp238RealHost(t, r, r.w.candidate.ingress) }
			}
			probe := lanetD37Block(t, change, host)
			_, requestErr := probe.r.w.candidate.ingress.request(sp238DirectLease(t, probe.r), sp238DirectInput(t, probe.r))
			registers := hostRefused[label] && !withHost
			switch {
			case registers:
				require.NoError(t, requestErr, "%s without the host", label)
			case hostRefused[label]:
				require.ErrorIs(t, requestErr, ErrRegistrationIngress, label)
				require.ErrorIs(t, requestErr, errCurrentLocalDependency, label)
			default:
				require.ErrorIs(t, requestErr, ErrRegistrationIngress, "%s host=%v", label, withHost)
				require.ErrorIs(t, requestErr, errInvalidRegistrationRecord, "%s host=%v", label, withHost)
			}

			b := lanetD37Block(t, change, host)
			snapshot := b.bw.w.store.JournalLen()
			for attempt := 1; attempt <= 2; attempt++ {
				res := b.run(t, attempt)
				out, _ := json.Marshal(res)
				t.Logf("LANET_D37_SWEEP host=%v %q request=%q %s", withHost, label, lanetErr(requestErr), out)
				require.Empty(t, res.Err, "%s host=%v attempt %d", label, withHost, attempt)
				require.False(t, res.IsDRWA, "%s host=%v attempt %d", label, withHost, attempt)
				require.Equal(t, 1, res.Index, "%s host=%v attempt %d", label, withHost, attempt)
				require.Equal(t, "successor (transferOwnership executed)", res.AAAOwner, "%s host=%v attempt %d", label, withHost, attempt)
				if registers {
					require.Equal(t, uint64(1), res.RegistryCount, "%s without the host attempt %d: it registers", label, attempt)
					require.Equal(t, "CONSUMED", res.IntentStatus, "%s without the host attempt %d", label, attempt)
				} else {
					require.Zero(t, res.RegistryCount, "%s host=%v attempt %d", label, withHost, attempt)
					require.Equal(t, "OPEN", res.IntentStatus, "%s host=%v attempt %d", label, withHost, attempt)
				}
				require.NoError(t, b.bw.w.store.RevertToSnapshot(snapshot))
			}
		}
	}
}
