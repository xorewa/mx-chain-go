package drwa

import (
	"encoding/binary"
	"fmt"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// The setup half's writers at the budget's limit once withdrawals are counted
// (owner decisions 106, 114 item 7, 115, 117; DEFECTS 46 as corrected on
// b16d5b9115). Expected outcomes fixed before any run:
// evidence/sp2_38_budget_limit_s_20261130/EXPECTED.md (11b77266...). The
// world is sp238SProcessorNew; the second record is planted in its store
// before the transaction, as a withdrawal or a corruption would leave it.

const sp238SExemptKey = scopedAdmissionPrefix + "exempt"

func sp238SExempt(epoch uint64, count uint64) []byte {
	record := make([]byte, 16)
	binary.BigEndian.PutUint64(record, epoch)
	binary.BigEndian.PutUint64(record[8:], count)
	return record
}

type sp238SLimitCase struct {
	next   string   // the seal's or the open's phase, or "" for a driver
	driver []string // the driver call, when next is ""
}

func (c sp238SLimitCase) String() string {
	if c.next != "" {
		return c.next
	}
	return c.driver[0] + " " + c.driver[1]
}

// run builds the world with the limits, lets plant change the store, runs
// the call and reports whether it succeeded; on a refusal it requires the
// ordinary denial with nothing written or sent.
func (c sp238SLimitCase) run(t *testing.T, limits RegistrationResourceLimits, plant func(p *sp238SProcessor), label string) bool {
	t.Helper()
	p := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: c.next, driver: c.driver, limits: &limits})
	if plant != nil {
		plant(p)
	}
	before := map[string][]byte{"lifecycle": p.lifecycle(), "budget": p.r.system([]byte(scopedAdmissionPrefix + "budget")),
		"exempt": p.r.system([]byte(sp238SExemptKey)), "phase": p.r.system(sp238SPhaseKey(p.ceb, "SETUP_READY_ACK"))}
	var code vmcommon.ReturnCode
	var err error
	if c.next != "" {
		code, err = p.r.run()
	} else {
		code, err = p.runOrdinary()
	}
	require.NoError(t, err, label)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution, label)
	require.NotEqual(t, vmcommon.ExecutionFailed, code, "%s: not the fatal class", label)
	if code == vmcommon.Ok {
		return true
	}
	require.Equal(t, vmcommon.UserError, code, "%s: an ordinary denial", label)
	after := map[string][]byte{"lifecycle": p.lifecycle(), "budget": p.r.system([]byte(scopedAdmissionPrefix + "budget")),
		"exempt": p.r.system([]byte(sp238SExemptKey)), "phase": p.r.system(sp238SPhaseKey(p.ceb, "SETUP_READY_ACK"))}
	require.Equal(t, before, after, "%s: nothing written", label)
	require.Empty(t, p.legs(), "%s: nothing sent", label)
	return false
}

// boundary returns the smallest limit on the axis for which the call
// succeeds, checking every limit from 1 to three past it.
func (c sp238SLimitCase) boundary(t *testing.T, axis string, plant func(p *sp238SProcessor)) uint64 {
	t.Helper()
	first := uint64(0)
	for n := uint64(1); n <= 40; n++ {
		limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
		if axis == "Records" {
			limits.Records = n
		} else {
			limits.NewRecordsPerEpoch = n
		}
		ok := c.run(t, limits, plant, fmt.Sprintf("%s, %s %d", c, axis, n))
		if first == 0 && ok {
			first = n
		}
		if first != 0 {
			require.True(t, ok, "%s, %s %d: every limit above the first sufficient one suffices", c, axis, n)
			if n >= first+3 {
				break
			}
		}
	}
	require.NotZero(t, first, "%s, %s: some limit suffices", c, axis)
	return first
}

func sp238SPlantExempt(epochDelta int64, count uint64) func(p *sp238SProcessor) {
	return func(p *sp238SProcessor) {
		epoch := uint64(int64(p.r.w.header.Epoch) + epochDelta)
		sp238Put(p.r.t, p.r.w.store, []byte(sp238SExemptKey), sp238SExempt(epoch, count))
	}
}

var (
	sp238SLimitSeal  = sp238SLimitCase{next: "SETUP_SEALED"}
	sp238SLimitOpen  = sp238SLimitCase{next: "OPEN"}
	sp238SLimitPhase = sp238SLimitCase{driver: []string{"DRWAOpenSetupPhase", "SETUP_READY_ACK"}}
)

// E1-E4 and E6's boundaries.
func TestQualSP238SSetupWritersAreFullOnTheRatePlusTheWithdrawalsCount(t *testing.T) {
	require.EqualValues(t, 4, sp238SLimitSeal.boundary(t, "NewRecordsPerEpoch", nil), "the control: D37's seal boundary with count zero")
	require.EqualValues(t, 3, sp238SLimitOpen.boundary(t, "NewRecordsPerEpoch", nil), "the control: D37's open boundary")
	phase := sp238SLimitPhase.boundary(t, "NewRecordsPerEpoch", nil)
	t.Logf("SP2-38 E6 MEASURED: the phase opening's rate boundary with count zero is %d", phase)
	for _, c := range []uint64{1, 3} {
		require.EqualValues(t, 4+c, sp238SLimitSeal.boundary(t, "NewRecordsPerEpoch", sp238SPlantExempt(0, c)), "E1, count %d", c)
		require.EqualValues(t, 3+c, sp238SLimitOpen.boundary(t, "NewRecordsPerEpoch", sp238SPlantExempt(0, c)), "E2, count %d", c)
		require.EqualValues(t, phase+c, sp238SLimitPhase.boundary(t, "NewRecordsPerEpoch", sp238SPlantExempt(0, c)), "E6, count %d", c)
	}
	require.EqualValues(t, 4, sp238SLimitSeal.boundary(t, "NewRecordsPerEpoch", sp238SPlantExempt(-1, 5)), "E3: an earlier epoch's count does not apply")
	require.EqualValues(t, 3, sp238SLimitOpen.boundary(t, "NewRecordsPerEpoch", sp238SPlantExempt(-1, 5)), "E3")
	// E4: the count is not on the record axis - the record boundary with a
	// count of 3 equals the same world's count-zero record boundary. (First
	// form: the absolute values 6 and 5 of this world on b16d5b9115; they move
	// with what the base world plants, which the D37 test pins, and Lane E's
	// base-world completion of owner decisions 115/128 moves them to 9 and 8
	// - measured. The claim is the equality, not the values.)
	sealRecords, openRecords := sp238SLimitSeal.boundary(t, "Records", nil), sp238SLimitOpen.boundary(t, "Records", nil)
	require.EqualValues(t, sealRecords, sp238SLimitSeal.boundary(t, "Records", sp238SPlantExempt(0, 3)), "E4: the count is not on the record axis")
	require.EqualValues(t, openRecords, sp238SLimitOpen.boundary(t, "Records", sp238SPlantExempt(0, 3)), "E4")
	t.Logf("SP2-38 E4: record boundaries seal %d, open %d, with and without the count", sealRecords, openRecords)
}

// E5 and E6's integrity cases: generous limits, the second record corrupt.
func TestQualSP238SSetupWritersMeetACorruptSecondRecordAsAnOrdinaryDenial(t *testing.T) {
	generous := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	for name, plant := range map[string]func(p *sp238SProcessor){
		"absent":        func(p *sp238SProcessor) { sp238Put(p.r.t, p.r.w.store, []byte(sp238SExemptKey), nil) },
		"15 bytes":      func(p *sp238SProcessor) { sp238Put(p.r.t, p.r.w.store, []byte(sp238SExemptKey), make([]byte, 15)) },
		"17 bytes":      func(p *sp238SProcessor) { sp238Put(p.r.t, p.r.w.store, []byte(sp238SExemptKey), make([]byte, 17)) },
		"a later epoch": sp238SPlantExempt(1, 0),
	} {
		for _, c := range []sp238SLimitCase{sp238SLimitSeal, sp238SLimitOpen, sp238SLimitPhase} {
			require.True(t, c.run(t, generous, nil, fmt.Sprintf("%s control", c)), "%s: the control succeeds with the genesis second record", c)
			require.False(t, c.run(t, generous, plant, fmt.Sprintf("%s, second record %s", c, name)), "%s, second record %s: refused", c, name)
		}
	}
}
