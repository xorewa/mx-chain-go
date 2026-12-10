package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Package 31.2 (SP2-31, F04: Plan L496; Part A F.2 L11037, IA-12 L11115).
// In-process qualification of the existing scoped admission owner contract
// (scopedAdmissionRecords.go:59 construction, :88 scope): every construction
// input is refused on its own, and a refused construction writes nothing.
// The mandates, the clock and the store are the existing SYNTHETIC fixtures
// (qualScopedNew); no appointment, currentization, admission or network
// execution is supplied or implied (entries 204, 260; PACKAGES-282.tsv:23).

func TestQualClaudePkg312OwnerConstructionRefusesEachMissingInput(t *testing.T) {
	f := qualScopedNew(t)
	limits := scopedAdmissionLimits{4096, 100, 1 << 20, 100}
	type args struct {
		accounts   *qualNativeStore
		boundary   *RollbackContainment
		marshaller marshal.Marshalizer
		domain     []byte
		limits     scopedAdmissionLimits
		mandates   scopedAdmissionMandates
		timeSource HeaderTimeSource
	}
	valid := func() args {
		return args{f.store, f.boundary, &marshal.GogoProtoMarshalizer{}, []byte(qualFixtureDomain), limits, f.mandates, qualClockSource(f.clock, f.store)}
	}
	build := func(a args) (*scopedAdmissionRecords, error) {
		return newScopedAdmissionRecords(a.accounts, a.boundary, a.marshaller, blake2b.NewBlake2b(), a.domain, a.limits, a.mandates, a.timeSource)
	}
	records, err := build(valid())
	require.NoError(t, err)
	require.NotNil(t, records)

	// A store of its own that no rollback boundary owns, with a clock over
	// that same store: only the ownership rule refuses it.
	unowned := qualRegistrationStore(t, 0)
	var typedNil *qualScopedMandates
	for label, change := range map[string]func(*args){
		"no rollback boundary":           func(a *args) { a.boundary = nil },
		"no mandates":                    func(a *args) { a.mandates = nil },
		"typed-nil mandates":             func(a *args) { a.mandates = typedNil },
		"no time source":                 func(a *args) { a.timeSource = nil },
		"a time source of another store": func(a *args) { a.timeSource = qualClockSource(f.clock, unowned) },
		"no domain":                      func(a *args) { a.domain = nil },
		"no record count limit":          func(a *args) { a.limits.records = 0 },
		"no retained bytes limit":        func(a *args) { a.limits.retainedBytes = 0 },
		"no per-epoch record limit":      func(a *args) { a.limits.newRecordsPerEpoch = 0 },
		"a store the boundary does not own": func(a *args) {
			a.accounts, a.timeSource = unowned, qualClockSource(f.clock, unowned)
		},
		"no marshaller":                  func(a *args) { a.marshaller = nil },
		"no record bound":                func(a *args) { a.limits.recordBytes = 0 },
		"a domain over the record bound": func(a *args) { a.limits.recordBytes = len(qualFixtureDomain) - 1 },
	} {
		a := valid()
		change(&a)
		rootBefore, journalBefore := qualSP224State(t, f.store)
		otherBefore, otherJournal := qualSP224State(t, unowned)
		got, err := build(a)
		require.Error(t, err, label)
		require.Nil(t, got, label)
		rootAfter, journalAfter := qualSP224State(t, f.store)
		otherAfter, otherJournalAfter := qualSP224State(t, unowned)
		require.Equal(t, rootBefore, rootAfter, label)
		require.Equal(t, journalBefore, journalAfter, label)
		require.Equal(t, otherBefore, otherAfter, label)
		require.Equal(t, otherJournal, otherJournalAfter, label)
	}

	// The domain exactly at the record bound is accepted: the bound is not
	// tightened by the refusal above.
	atBound := valid()
	atBound.limits.recordBytes = len(qualFixtureDomain)
	_, err = build(atBound)
	require.NoError(t, err)
}

// 31.2: the scope is exactly the native creating owner's address, a present
// programme and the record domain (scopedAdmissionRecords.go:88). An owner
// of another width or no programme names no scope; the scope of a valid
// tuple is the framed triple.
func TestQualClaudePkg312ScopeIsTheExactOwnerProgrammeDomain(t *testing.T) {
	f := qualScopedNew(t)
	owner := bytes.Repeat([]byte{1}, 32)
	scope, err := f.records.scope(owner, []byte("program"))
	require.NoError(t, err)
	require.Equal(t, qualRecordFrame([]byte(qualFixtureDomain), owner, []byte("program")), scope)
	for label, run := range map[string]func() ([]byte, error){
		"no owner":             func() ([]byte, error) { return f.records.scope(nil, []byte("program")) },
		"an owner of 31 bytes": func() ([]byte, error) { return f.records.scope(owner[:31], []byte("program")) },
		"an owner of 33 bytes": func() ([]byte, error) { return f.records.scope(append(bytes.Clone(owner), 1), []byte("program")) },
		"no programme":         func() ([]byte, error) { return f.records.scope(owner, nil) },
		"an empty programme":   func() ([]byte, error) { return f.records.scope(owner, []byte{}) },
	} {
		got, e := run()
		require.ErrorIs(t, e, errScopedAdmission, label)
		require.Nil(t, got, label)
	}
	other, err := f.records.scope(bytes.Repeat([]byte{3}, 32), []byte("program"))
	require.NoError(t, err)
	require.NotEqual(t, scope, other, "another owner is another scope")
}
