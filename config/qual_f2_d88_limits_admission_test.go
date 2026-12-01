package config

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

// These checks exercise only startup declaration validation. They do not
// allocate storage at a declared limit or execute a transaction.
func TestQualF2D88ProgrammeLimitsAdmissionBoundaries(t *testing.T) {
	minimum := DRWAInitialProgrammeLimits{
		Files: 1, FileBytes: 1, AggregateBytes: 1, RecordBytes: 1,
		FieldBytes: 1, RoleBytes: 1, Members: 5,
		Records: 1, RetainedBytes: 1, NewRecordsPerEpoch: 1,
		AdmissionRole: []byte("a"), IndependentRole: []byte("b"),
	}
	require.NoError(t, minimum.Validate())

	for _, tc := range []struct {
		name     string
		change   func(*DRWAInitialProgrammeLimits)
		accepted bool
	}{
		// DRWAInitialProgrammeLimits.Validate: signed positive declarations,
		// and the minimum roster size. Type maxima do not allocate resources.
		{"files zero", func(l *DRWAInitialProgrammeLimits) { l.Files = 0 }, false},
		{"files negative", func(l *DRWAInitialProgrammeLimits) { l.Files = -1 }, false},
		{"files representation maximum", func(l *DRWAInitialProgrammeLimits) { l.Files = math.MaxInt }, true},
		{"file bytes zero", func(l *DRWAInitialProgrammeLimits) { l.FileBytes = 0 }, false},
		{"file bytes negative", func(l *DRWAInitialProgrammeLimits) { l.FileBytes = -1 }, false},
		{"aggregate below file", func(l *DRWAInitialProgrammeLimits) { l.AggregateBytes = l.FileBytes - 1 }, false},
		{"aggregate above file", func(l *DRWAInitialProgrammeLimits) { l.AggregateBytes = l.FileBytes + 1 }, true},
		{"record below file", func(l *DRWAInitialProgrammeLimits) { l.RecordBytes = l.FileBytes - 1 }, false},
		{"record above file", func(l *DRWAInitialProgrammeLimits) { l.RecordBytes = l.FileBytes + 1 }, true},
		{"file record aggregate representation maximum", func(l *DRWAInitialProgrammeLimits) {
			l.FileBytes, l.RecordBytes, l.AggregateBytes = math.MaxInt, math.MaxInt, math.MaxInt
		}, true},
		{"field bytes zero", func(l *DRWAInitialProgrammeLimits) { l.FieldBytes = 0 }, false},
		{"field bytes negative", func(l *DRWAInitialProgrammeLimits) { l.FieldBytes = -1 }, false},
		{"field bytes representation maximum", func(l *DRWAInitialProgrammeLimits) { l.FieldBytes = math.MaxInt }, true},
		{"role bytes zero", func(l *DRWAInitialProgrammeLimits) { l.RoleBytes = 0 }, false},
		{"role bytes negative", func(l *DRWAInitialProgrammeLimits) { l.RoleBytes = -1 }, false},
		{"role bytes representation maximum", func(l *DRWAInitialProgrammeLimits) { l.RoleBytes = math.MaxInt }, true},
		{"members below minimum", func(l *DRWAInitialProgrammeLimits) { l.Members = 4 }, false},
		{"members above minimum", func(l *DRWAInitialProgrammeLimits) { l.Members = 6 }, true},
		{"members representation maximum", func(l *DRWAInitialProgrammeLimits) { l.Members = math.MaxInt }, true},
		{"records zero", func(l *DRWAInitialProgrammeLimits) { l.Records = 0 }, false},
		{"records representation maximum", func(l *DRWAInitialProgrammeLimits) { l.Records = math.MaxUint64 }, true},
		{"retained bytes zero", func(l *DRWAInitialProgrammeLimits) { l.RetainedBytes = 0 }, false},
		{"retained bytes representation maximum", func(l *DRWAInitialProgrammeLimits) { l.RetainedBytes = math.MaxUint64 }, true},
		{"new records zero", func(l *DRWAInitialProgrammeLimits) { l.NewRecordsPerEpoch = 0 }, false},
		{"new records representation maximum", func(l *DRWAInitialProgrammeLimits) { l.NewRecordsPerEpoch = math.MaxUint64 }, true},
		{"admission role empty", func(l *DRWAInitialProgrammeLimits) { l.AdmissionRole = nil }, false},
		{"admission role exceeds bound", func(l *DRWAInitialProgrammeLimits) { l.AdmissionRole = []byte("aa") }, false},
		{"independent role empty", func(l *DRWAInitialProgrammeLimits) { l.IndependentRole = nil }, false},
		{"independent role exceeds bound", func(l *DRWAInitialProgrammeLimits) { l.IndependentRole = []byte("bb") }, false},
		{"equal roles", func(l *DRWAInitialProgrammeLimits) { l.IndependentRole = []byte("a") }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limits := minimum.Clone()
			tc.change(limits)
			err := limits.Validate()
			if tc.accepted {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrDRWAInitialProgrammeLimits)
			}
		})
	}
}
