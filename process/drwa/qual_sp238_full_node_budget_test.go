package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// composeWith is compose with the owners' limits given: the carrier funding
// and the effects owner on the world's candidate, as a metachain node has
// them.
func (r *sp238Registration) composeWith(limits RegistrationResourceLimits) (*CarrierFunding, *RegistrationEffectsOwner) {
	r.t.Helper()
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Block: &sp238Clock{r}, Prices: &sp238Prices{}, Limits: limits, RecordBytes: 4096})
	require.NoError(r.t, err)
	effects, err := NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), Block: &sp238Clock{r}, Funding: funding, Gas: func() uint64 { return 0 }, Shards: 3, Limits: limits,
		RecordBytes: 4096})
	require.NoError(r.t, err)
	require.NoError(r.t, r.w.candidate.writer.SetCarrierFunding(funding))
	require.NoError(r.t, r.w.candidate.writer.SetRegistrationEffects(effects))
	return funding, effects
}

const (
	sp238BudgetDenied     = "denied"
	sp238BudgetFatal      = "FATAL"
	sp238BudgetRegistered = "registered"
)

// sp238FullNodeOutcome runs the world's well-formed registration on a node in
// its FULL shape - the ingress, the carrier funding, the effects owner and,
// with host, the product's convergence host with the readiness owner - every
// owner with the same three limits, as a node's one accessor gives them.
func sp238FullNodeOutcome(t *testing.T, limits RegistrationResourceLimits, host bool) string {
	t.Helper()
	r := sp238RegistrationNew(t, 1000, nil)
	ingress := r.install()
	ingress.args.Limits = limits
	r.composeWith(limits)
	require.NoError(t, InstallMetachainCarrierNames(r.w.builtIns))
	if host {
		sp238RealHostWith(t, r, ingress, limits)
	}
	code, err := r.run()
	switch {
	case errors.Is(err, vm.ErrDRWAExecution):
		require.ErrorIs(t, err, errScopedAdmission, "%+v", limits)
		require.Zero(t, r.count(), "%+v", limits)
		require.Equal(t, "OPEN", r.status(), "%+v", limits)
		return sp238BudgetFatal
	case code == vmcommon.Ok:
		require.NoError(t, err, "%+v", limits)
		require.Equal(t, uint64(1), r.count(), "%+v", limits)
		require.Equal(t, "CONSUMED", r.status(), "%+v", limits)
		return sp238BudgetRegistered
	}
	require.NoError(t, err, "%+v", limits)
	require.Equal(t, vmcommon.UserError, code, "%+v", limits)
	require.Zero(t, r.count(), "%+v", limits)
	require.Equal(t, "OPEN", r.status(), "%+v", limits)
	return sp238BudgetDenied
}

// DEFECTS item 37, corrected for a node in its full shape. Before, this test
// PINNED THE DEFECT as a measurement: at a108688225 a band two records wide
// on each axis ended in vm.ErrDRWAExecution (the funding record and the
// record of the creator's withheld effects were retained in the journal
// without being asked for); at 047b27b032, with the funding record asked
// for, one record wide (the withheld record). Now the withheld record is
// asked for at its bound - its key and the record bound, the one size known
// before the creator runs - and NO limit set ends in the fatal class.
//
// The world's well-formed registration on the full-shaped node (ingress,
// carrier funding, effects owner and, with host, the product's convergence
// host; every owner with the same limits): on each axis every limit is a
// denial up to a boundary and a registration above it - never the fatal
// class.
//
// THE PRICE of asking before the creator runs, pinned here so that it is
// seen: on the retained-bytes axis the smallest limit that registers is now
// 6,016 bytes without a host and 6,912 with one (grid points, before the
// base world counted decision-1's records: now 6,656 and 7,552); the same world registered
// from 2,944 and 3,712 before (those limits were ABOVE the fatal band). The
// difference is the record bound, 4,096, against the 949 bytes the creator's
// results take in this world: a registration is refused while less than the
// record bound, but more than it needs, is free. The record and rate axes
// are exact (the withheld record is one record either way).
func TestQualSP238AFullNodesBudgetNeverMakesARegistrationFatal(t *testing.T) {
	ample := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	for _, host := range []bool{false, true} {
		require.Equal(t, sp238BudgetRegistered, sp238FullNodeOutcome(t, ample, host), "control, host=%v", host)
	}
	// The largest limit that is still a denial, per axis.
	// Owner decision 128: the world's planted budget counts the genesis
	// exempt record (+1 record, +49 bytes). Before: records 4 and 6, bytes
	// 5888 and 6784; the rate is unchanged (the plant's rate fields are zero).
	// The bytes are the last denied point of the grid below (steps of 128
	// from 1536): the boundary moved by 49 bytes - past one grid point
	// without a host (5888 -> 6016), not past one with it (6784 stays).
	// Owner decisions 115 and 128 item 1 (the base world counts what the
	// admission of decision-1 retained: its record, the standing record and
	// its withdrawal record's reserved room): +3 records, +577 bytes (the
	// planted budget 5 records, 691 bytes; measured). Before: records 5 and
	// 7, bytes 6016 and 6784; the rate unchanged (decision-1 admitted in an
	// epoch before the block). Bytes on the grid: the first registering
	// point 6144 -> 6656 without a host, 6912 -> 7552 with one.
	lastDenied := map[bool]map[string]uint64{
		false: {"records": 8, "rate": 3, "bytes": 6528},
		true:  {"records": 10, "rate": 5, "bytes": 7424},
	}
	expect := func(host bool, axis string, v uint64) string {
		if v <= lastDenied[host][axis] {
			return sp238BudgetDenied
		}
		return sp238BudgetRegistered
	}
	outcomes := 0
	for _, host := range []bool{false, true} {
		for v := uint64(1); v <= 12; v++ {
			limits := RegistrationResourceLimits{Records: v, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
			require.Equal(t, expect(host, "records", v), sp238FullNodeOutcome(t, limits, host), "host=%v, %d retained records", host, v)
			limits = RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: v}
			require.Equal(t, expect(host, "rate", v), sp238FullNodeOutcome(t, limits, host), "host=%v, %d new records per epoch", host, v)
			outcomes += 2
		}
		for v := uint64(1536); v <= 9216; v += 128 {
			limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: v, NewRecordsPerEpoch: 100}
			require.Equal(t, expect(host, "bytes", v), sp238FullNodeOutcome(t, limits, host), "host=%v, %d retained bytes", host, v)
			outcomes++
		}
	}
	require.Equal(t, 2*(24+61), outcomes, "every limit set of the grid was run, none fatal")
}

// The record of the creator's withheld results IS in the list the read-only
// check asks for on the product path, at its bound: the owner the candidate
// binds answers withheldWrite with the effects owner's own bound for the next
// member - the member's key and a value of the record bound. Without an
// effects owner nothing is asked.
func TestQualSP238TheWithheldRecordIsAskedForAtItsBoundOnTheProductPath(t *testing.T) {
	limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	asking := func(r *sp238Registration) interface {
		withheldWrite(tokenID []byte) ([]scopedAdmissionWrite, error)
	} {
		owner, err := r.w.candidate.BindIntent(r.ctx.intentID, r.ctx.intentHash, ReservedManagerAddress(), &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
		require.NoError(t, err)
		_, isCandidate := owner.registration.(*registrationCandidate)
		require.True(t, isCandidate, "the product path binds the candidate")
		answering, answers := owner.registration.(interface {
			withheldWrite(tokenID []byte) ([]scopedAdmissionWrite, error)
		})
		require.True(t, answers)
		return answering
	}
	// The check's placeholder for the world's ticker: the ticker, a hyphen
	// and six characters.
	token := []byte("TOKEN-000000")
	plain := sp238RegistrationNew(t, 1000, nil)
	plain.install()
	none, err := asking(plain).withheldWrite(token)
	require.NoError(t, err)
	require.Empty(t, none, "no effects owner: nothing is withheld")

	r := sp238RegistrationNew(t, 1000, nil)
	r.install()
	_, effects := r.composeWith(limits)
	asked, err := asking(r).withheldWrite(token)
	require.NoError(t, err)
	require.Len(t, asked, 1)
	own, err := effects.withheldBound(token)
	require.NoError(t, err)
	require.Equal(t, own, asked[0])
	key, err := effects.key(token)
	require.NoError(t, err)
	require.Equal(t, key, asked[0].key)
	require.Len(t, asked[0].value, 4096, "the record bound")
	_, err = (*RegistrationEffectsOwner)(nil).withheldBound(token)
	require.ErrorIs(t, err, ErrRegistrationEffects)
	_, err = (*RegistryRegistration)(nil).withheldWrite(token)
	require.ErrorIs(t, err, ErrInvalidRegistryRegistration)
	_, err = (*registrationCandidate)(nil).withheldWrite(token)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	_, err = (*registrationCandidate)(nil).fundingWrite(nil, token)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)

	// The record the creator really leaves fits the bound that was asked for.
	done := sp238RegistrationNew(t, 1000, nil)
	done.install()
	_, doneEffects := done.composeWith(limits)
	require.NoError(t, InstallMetachainCarrierNames(done.w.builtIns))
	code, err := done.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	records, err := newRegistrationRecords(done.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	intent, err := records.intent(done.ctx.intentID)
	require.NoError(t, err)
	realKey, err := doneEffects.key(intent.tokenID)
	require.NoError(t, err)
	require.Len(t, realKey, len(key), "the placeholder token has the real token's length")
	real := done.system(realKey)
	require.NotEmpty(t, real)
	require.LessOrEqual(t, len(real), 4096)
	t.Logf("SP2-38_WITHHELD the creator's record: %d bytes; asked for: %d", len(real), len(asked[0].value))
}

// The funding record of the member's registry delta IS in the list the
// registration's read-only check asks the budget for, on the PRODUCT path:
// the owner the lease's candidate binds (registrationCandidate.BindIntent
// sets the owner's registration to the candidate, not to the writer).
//
// Two ways: (1) the bound owner's registration answers fundingWrite, and
// its answer is exactly the funding owner's own acceptWrite for the next
// member; (2) a limit that holds the consumption's two records and the
// phase's two but not the funding record is a DENIAL by the request itself,
// with the budget's cause (it was the fatal class at a108688225).
//
// NOT tested here: the check's refusal of an owner whose registration cannot
// answer at all. Both product types answer (the candidate and the writer);
// no product path binds another.
func TestQualSP238TheFundingRecordIsAskedForOnTheProductPath(t *testing.T) {
	limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	r := sp238RegistrationNew(t, 1000, nil)
	r.install()
	funding, _ := r.composeWith(limits)
	owner, err := r.w.candidate.BindIntent(r.ctx.intentID, r.ctx.intentHash, ReservedManagerAddress(), &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	_, isCandidate := owner.registration.(*registrationCandidate)
	require.True(t, isCandidate, "the product path binds the candidate")
	answering, answers := owner.registration.(interface {
		fundingWrite(account state.UserAccountHandler, tokenID []byte) ([]scopedAdmissionWrite, error)
	})
	require.True(t, answers)
	account, err := r.w.candidate.writer.state.systemAccount()
	require.NoError(t, err)
	token := []byte("TICKER-000000")
	asked, err := answering.fundingWrite(account, token)
	require.NoError(t, err)
	require.Len(t, asked, 1)
	count, err := registrationCount(account)
	require.NoError(t, err)
	own, err := funding.acceptWrite(RegistryDeltaCarrierClass, registryDeltaEffect(token, count), r.w.candidate.writer.shards)
	require.NoError(t, err)
	require.Equal(t, own, asked[0], "exactly the record the funding owner will retain")
	require.NotEmpty(t, asked[0].value)

	// (2) With the host: the budget holds five records with the baseline
	// (two of the consumption, two of the phase); the funding record is the
	// sixth.
	five := RegistrationResourceLimits{Records: 5, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	denied := sp238RegistrationNew(t, 1000, nil)
	ingress := denied.install()
	ingress.args.Limits = five
	denied.composeWith(five)
	require.NoError(t, InstallMetachainCarrierNames(denied.w.builtIns))
	sp238RealHostWith(t, denied, ingress, five)
	request, requestErr := ingress.request(sp238DirectLease(t, denied), sp238DirectInput(t, denied))
	require.Nil(t, request)
	require.ErrorIs(t, requestErr, ErrRegistrationIngress)
	require.ErrorIs(t, requestErr, errScopedAdmission, "refused by the budget, for the funding record")
	require.Equal(t, sp238BudgetDenied, sp238FullNodeOutcome(t, five, true))
}
