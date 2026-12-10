package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// These are constructor-only refusal checks. Neither supplier authorizes any
// enrollment or currentization, and no assessment or transition is executed.
func TestQualBaseR31D01ConstructorRefusesIncompleteDependencies(t *testing.T) {
	for _, name := range []string{"D01-02_missing_current", "D01-03_missing_time", "D01-05_different_store"} {
		t.Run(name, func(t *testing.T) {
			store := qualRegistrationStore(t, 0)
			gate := sp238Gate(t, store)
			clock, _ := qualHeaderTimeOwnerAndFlags(t)
			time := qualClockSource(clock, store)
			domain := sp226Hash([]byte("constructor-only test domain"))
			bounds := authorityBodyBounds{4096, 2048, 64, 10}
			source := &qualD01AssessmentMaterial{err: errD01Enrollment}
			current := &qualD01CanonicalRefusal{}

			// Establish that the common constructor fixture is otherwise valid.
			owner, err := newD01EnrollmentAssessmentOwner(gate, time, domain, bounds, source, current)
			require.NoError(t, err)
			require.NotNil(t, owner)
			require.NotNil(t, gate.current)

			switch name {
			case "D01-02_missing_current":
				gate = &LocalDependencyGate{codec: gate.codec}
			case "D01-03_missing_time":
				time = nil
			case "D01-05_different_store":
				other := qualRegistrationStore(t, 0)
				require.NotSame(t, store, other)
				time = qualClockSource(clock, other)
			}
			owner, err = newD01EnrollmentAssessmentOwner(gate, time, domain, bounds, source, current)
			require.ErrorIs(t, err, errD01Enrollment)
			require.Nil(t, owner)
			require.Zero(t, current.calls)
		})
	}
}
