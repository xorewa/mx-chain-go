package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Actual native enrolment transaction with independent exact record/byte
// arithmetic. The bound is constructed from this fixture, not a proposed or
// selected network parameter. An ordinary resource refusal retains nothing.
func TestQualF4SP229NativeEnrolmentBudgetBoundary(t *testing.T) {
	for _, admitted := range []bool{true, false} {
		name := "exact_limit"
		if !admitted {
			name = "ordinary_capacity_refusal"
		}
		t.Run(name, func(t *testing.T) {
			e := sp238EnrolNew(t, sp238EnrolOptions{})
			e.arm(3000000) // Existing processor fixture price.
			key := []byte(scopedAdmissionPrefix + "budget")
			before := bytes.Clone(e.system(key))
			require.Len(t, before, 32)
			for _, head := range e.heads() {
				require.Empty(t, head)
			}
			planned := map[string][]byte{}
			for i, body := range [][]byte{e.appointment.admission, e.appointment.independent} {
				purpose := []string{"REGISTER_TOKEN_ADMISSION", "REGISTER_TOKEN"}[i]
				version := qualScopedHash("VERSION", e.scope, nil, body)
				planned[string(append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", e.scope, []byte(purpose))...))] =
					qualRecordFrame(e.scope, version)
				planned[string(append([]byte(scopedAdmissionPrefix+"version@"), version...))] =
					qualRecordFrame(e.scope, nil, body)
			}
			require.Len(t, planned, 4)
			increase := uint64(0)
			for k, val := range planned {
				require.Empty(t, e.system([]byte(k)))
				increase += uint64(len(k) + len(val))
			}
			limits := RegistrationResourceLimits{
				Records:            binary.BigEndian.Uint64(before) + uint64(len(planned)),
				RetainedBytes:      binary.BigEndian.Uint64(before[8:]) + increase,
				NewRecordsPerEpoch: uint64(len(planned)),
			}
			if !admitted {
				limits.Records--
			}
			e.ingress.args.Limits = limits
			meter, off := sp238Metered(e.w.store.qualNativeStore)
			var code vmcommon.ReturnCode
			work := meter.measure(t, func() error {
				var err error
				code, err = e.run()
				return err
			})
			off()
			after := e.system(key)
			if admitted {
				require.Equal(t, vmcommon.Ok, code)
				require.Equal(t, limits.Records, binary.BigEndian.Uint64(after))
				require.Equal(t, limits.RetainedBytes, binary.BigEndian.Uint64(after[8:]))
				require.Equal(t, limits.NewRecordsPerEpoch, binary.BigEndian.Uint64(after[24:]))
				for k, val := range planned {
					require.Equal(t, val, e.system([]byte(k)))
				}
				// The observed native enrolment footprint must also survive a
				// recreation of the native accounts trie at its committed
				// root, not just an in-memory read before commit.
				root, err := e.w.store.Commit()
				require.NoError(t, err)
				require.NoError(t, e.w.store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
				account, err := e.w.store.GetExistingAccount(core.SystemAccountAddress)
				require.NoError(t, err)
				user, ok := account.(state.UserAccountHandler)
				require.True(t, ok)
				committedBudget, _, err := user.RetrieveValue(key)
				require.NoError(t, err)
				require.Equal(t, after, committedBudget)
				for k, val := range planned {
					stored, _, err := user.RetrieveValue([]byte(k))
					require.NoError(t, err)
					require.Equal(t, val, stored)
				}
				readRoot, err := e.w.store.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, readRoot)
				require.Zero(t, e.w.store.JournalLen())
			} else {
				require.Equal(t, vmcommon.UserError, code)
				require.Zero(t, work.Writes, "no retained data writes")
				require.Equal(t, before, after)
				for k := range planned {
					require.Empty(t, e.system([]byte(k)))
				}
			}
			t.Logf("enrolment admitted=%t fixture_limits=%+v added_record_bytes=%d store_work=%+v", admitted, limits, increase, work)
		})
	}
}
