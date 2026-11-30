package drwa

import (
	"fmt"
	"math/big"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/vm"
)

// Owner decision 77 rule A, the dimension "block before enforcement"
// (DEFECTS item 28): for EVERY lease-bound operation, an original of that
// function that this node admits (the registration and the intent by the
// ingress, every other by an operation registered for it), carried by a
// destination miniblock of a block the node's epoch-and-round predicate
// rejects - before the epoch and before the round - is a denial: the
// miniblock is processed without a processing error at both attempts, the
// operation is not run, nothing of the registration's records changes, and
// the ordinary transaction after it executes. The list is the product's own
// (vm.DRWALeaseOperationFunctions), so an operation added later is swept.
func TestQualSP238NoLeaseBoundOperationInABlockBeforeEnforcementEndsInTheFatalClass(t *testing.T) {
	functions := vm.DRWALeaseOperationFunctions()
	sort.Strings(functions)
	// 7 -> 8 with the enrolment installed (DRWAEnrolProgrammeAuthorities),
	// 8 -> 9 with the admission (DRWAAdmitIssuer).
	require.Len(t, functions, 9)
	blocks := []struct {
		label string
		epoch uint32
		round uint64
	}{
		{"before the enforcement epoch", lanetEnforcementEpoch - 1, lanetEnforcementRound},
		{"before the enforcement round", lanetEnforcementEpoch, lanetEnforcementRound - 1},
		{"before both", lanetEnforcementEpoch - 1, lanetEnforcementRound - 1},
		{"the first block of the chain", 0, 0},
	}
	swept := 0
	for _, function := range functions {
		for _, at := range blocks {
			label := fmt.Sprintf("%s, %s", function, at.label)
			ran := 0
			b := lanetBlockBuildWith(t, func(b *lanetBlock) {
				w := b.bw.w
				if function == vm.DRWARegistrationFunction {
					// The world's own accepted-form registration.
					b.entries = append(b.entries, lanetBlockEntry{"1 " + function, w.tx, w.receipt, w.hash})
					return
				}
				tx, receipt, hash := b.bw.sign([]byte(function+"@00@01@02"), big.NewInt(0), 60000000, 0, false)
				b.entries = append(b.entries, lanetBlockEntry{"1 " + function, tx, receipt, hash})
			}, lanetEnforcedAt)
			w := b.bw.w
			run := map[string]LeaseOperation{}
			for _, name := range functions {
				run[name] = func(LeaseOperationCall) (*vmcommon.VMOutput, error) {
					ran++
					return nil, vm.ErrDRWAExecution
				}
			}
			w.candidate.operations = &leaseOperations{run: run}
			require.True(t, w.candidate.admitsReserved(function), label)
			w.end()
			header := &block.MetaBlockV3{Epoch: at.epoch, Round: at.round, TimestampMs: w.header.GetTimeStamp(), ChainID: w.header.GetChainID()}
			impl, isImpl := w.hook.(*hooks.BlockChainHookImpl)
			require.True(t, isImpl)
			install, end, err := impl.BeginDRWAHeaderEvaluationForHeader(header)
			require.NoError(t, err, label)
			require.NoError(t, install(header), label)
			_, contextErr := w.hook.EvaluatedHeaderTimeContext()
			require.ErrorIs(t, contextErr, ErrHeaderTimeBeforeEnforcement, label)
			snapshot := w.store.JournalLen()
			for attempt := 1; attempt <= 2; attempt++ {
				result := b.run(t, attempt)
				require.Empty(t, result.Err, "%s, attempt %d", label, attempt)
				require.False(t, result.IsDRWA, "%s, attempt %d", label, attempt)
				require.Equal(t, 1, result.Index, "%s, attempt %d: the whole miniblock", label, attempt)
				require.Equal(t, "OPEN", result.IntentStatus, "%s, attempt %d", label, attempt)
				require.Zero(t, result.RegistryCount, "%s, attempt %d", label, attempt)
				require.Equal(t, "successor (transferOwnership executed)", result.AAAOwner, "%s, attempt %d", label, attempt)
				require.NoError(t, w.store.RevertToSnapshot(snapshot))
			}
			require.Zero(t, ran, "%s: no operation is run before enforcement", label)
			end()
			swept++
		}
	}
	// 28 -> 32 with the enrolment installed, 32 -> 36 with the admission.
	require.Equal(t, 36, swept)
}

// The registration's five driver operations are not lease-bound: they reach
// the node through the system contract's endpoint, and one of them
// (DRWAInstallProgramAuthority) reads the header time itself. With no header
// context issued - the joined world's hook has no per-header predicate, so
// the state used here is an evaluation that issues none; the drivers read the
// same source and cannot tell the cause - every exact-shaped driver call
// through the real processor is an ordinary denial that sends nothing, never
// the fatal class.
func TestQualSP238NoRegistrationDriverWithoutAHeaderContextEndsInTheFatalClass(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	w, c := j.e.r.w, j.chain
	w.confirmEpoch()
	require.NoError(t, InstallMetachainCarrierNames(w.builtIns))
	w.candidate.drivers = c.drivers
	token := hexEncode(j.e.token)
	w.end()
	_, err := w.hook.EvaluatedHeaderTimeContext()
	require.ErrorIs(t, err, ErrInactiveHeaderTime)
	sent := len(w.results())
	functions := RegistrationDriverFunctionNames()
	require.Len(t, functions, 5)
	for _, function := range functions {
		for _, data := range []string{
			function + "@" + token,
			function + "@" + token + "@00000001",
			function + "@" + token + "@" + hexEncode([]byte("material")) + "@" + hexEncode([]byte("material")),
		} {
			code, runErr := j.driveRaw(t, data, 0)
			sp238Denied(t, data, code, runErr)
			for _, result := range w.results()[sent:] {
				require.NotContains(t, string(result.GetData()), "DRWA", data)
			}
			sent = len(w.results())
		}
	}
}
