package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY09NeedsfixActivationParentDecoderKeepsSourceFault(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"local", func(e error) error { return vm.DRWALocalRecordFault("activation parent", e) }, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := qualActivationNew(t)
			t.Cleanup(fixture.f.end)
			token := []byte("TOKEN-abcdef")
			key := append([]byte(registrationActivationPrefix), token...)
			raw := qualActivationValue(t, fixture.f.store, key)
			require.NotEmpty(t, raw)
			records := fixture.a.registration.owner.records
			fields, err := records.decodeActivationParent(raw, token)
			require.NoError(t, err)
			require.Equal(t, token, fields[0])
			root, journal := qualSP224State(t, fixture.f.store)
			native := records.marshaller
			defer func() { records.marshaller = native }()
			cause := errors.New("activation parent decoder unavailable")
			reached := 0
			records.marshaller = &testscommon.MarshallerStub{
				MarshalCalled: native.Marshal,
				UnmarshalCalled: func(obj interface{}, data []byte) error {
					if bytes.Equal(data, raw) {
						reached++
						return tc.wrap(cause)
					}
					return native.Unmarshal(obj, data)
				},
			}
			_, err = records.decodeActivationParent(raw, token)
			require.Equal(t, 1, reached, "the retained activation parent decoder was reached")
			require.ErrorIs(t, err, errActivationRecord)
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			after, afterJournal := qualSP224State(t, fixture.f.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

func TestY09NeedsfixActivationReadinessParentKeepsDecoderSourceFault(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"local", func(e error) error { return vm.DRWALocalRecordFault("activation parent", e) }, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := qualActivationNew(t)
			t.Cleanup(fixture.f.end)
			token := []byte("TOKEN-abcdef")
			key := append([]byte(registrationActivationPrefix), token...)
			binding := []byte("synthetic readiness binding")
			commitment := fixture.f.owner.records.hasher.Compute("selected parent commitment")
			raw := qualRecordFrame(token, fixture.f.owner.id, []byte("Active"), commitment)
			qualRecordPut(t, fixture.f.store, key, raw)
			qualRecordPut(t, fixture.f.store, []byte(qualConvergenceParent), qualRecordFrame(binding, commitment))
			phase := qualConvergenceNew(t, 3)
			phase.host.store, phase.host.binding = fixture.f.store, binding
			host := &activationReadinessHost{convergenceHost: phase.host, activation: fixture.a,
				binding: binding, token: token, intentID: fixture.f.owner.id}
			require.NoError(t, host.VerifyParent(binding, commitment), "the installed parent is valid")
			require.Equal(t, 1, phase.host.parentCalls)
			root, journal := qualSP224State(t, fixture.f.store)
			records := fixture.a.registration.owner.records
			native := records.marshaller
			defer func() { records.marshaller = native }()
			cause := errors.New("activation parent decoder unavailable")
			reached := 0
			records.marshaller = &testscommon.MarshallerStub{
				MarshalCalled: native.Marshal,
				UnmarshalCalled: func(obj interface{}, data []byte) error {
					if bytes.Equal(data, raw) {
						reached++
						return tc.wrap(cause)
					}
					return native.Unmarshal(obj, data)
				},
			}
			err := host.VerifyParent(binding, commitment)
			require.Equal(t, 1, reached, "the selected parent decoder was reached")
			require.Equal(t, 1, phase.host.parentCalls, "a source fault cannot reach the parent host")
			require.ErrorIs(t, err, errActivationRecord)
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			after, afterJournal := qualSP224State(t, fixture.f.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}
