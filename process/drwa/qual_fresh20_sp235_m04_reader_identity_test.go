package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A read-only historical replica observation for the independent reader
// contract. The malformed observation exists only in this test double's
// immutable bytes; it is never written to the real native store, and no
// product writer or validation predicate is altered.
type fresh20M04ReadFixture struct {
	state.AccountsAdapter
	t            *testing.T
	pointerKey   []byte
	bodyKey      []byte
	pointer      []byte
	body         []byte
	pointerReads int
	bodyReads    int
}

type fresh20M04ReadAccount struct {
	state.UserAccountHandler
	fixture *fresh20M04ReadFixture
}

func (s *fresh20M04ReadFixture) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	account, err := s.AccountsAdapter.GetExistingAccount(address)
	if err != nil || !bytes.Equal(address, core.SystemAccountAddress) {
		return account, err
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok {
		return account, nil
	}
	return &fresh20M04ReadAccount{UserAccountHandler: user, fixture: s}, nil
}

func (s *fresh20M04ReadFixture) SaveAccount(vmcommon.AccountHandler) error {
	s.t.Error("reader attempted to save an account")
	return errCurrentLocalDependency
}

func (a *fresh20M04ReadAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	s := a.fixture
	switch {
	case bytes.Equal(key, s.pointerKey):
		s.pointerReads++
		return bytes.Clone(s.pointer), 0, nil
	case bytes.Equal(key, s.bodyKey):
		s.bodyReads++
		return bytes.Clone(s.body), 0, nil
	default:
		return a.UserAccountHandler.RetrieveValue(key)
	}
}

func (a *fresh20M04ReadAccount) SaveKeyValue([]byte, []byte) error {
	a.fixture.t.Error("reader attempted to write a key")
	return errCurrentLocalDependency
}

func fresh20M04HistoricalObservation(t *testing.T, store *qualNativeStore, gate *LocalDependencyGate, tc claudeM04Case) (*fresh20M04ReadFixture, func(string)) {
	t.Helper()
	base := store.AccountsAdapter
	keys := claudeM04Keys(tc.owner)
	// Check the real native values as well as the synthetic read observation.
	real := &qualNativeStore{AccountsAdapter: base}
	sameReal := claudeM04Snapshot(t, real, keys)
	require.Empty(t, qualRegistryValue(t, real, string(claudeM04PointerKey(tc.victim.body.token))))
	require.Empty(t, qualRegistryValue(t, real, string(claudeM04BodyKey(tc.victim.body.token, 1))))
	pointer, err := gate.codec.frame(binary.BigEndian.AppendUint64(nil, 1), tc.body.hash)
	require.NoError(t, err)
	require.NotEqual(t, tc.victim.body.token, tc.body.body.token)
	f := &fresh20M04ReadFixture{
		AccountsAdapter: base, t: t,
		pointerKey: claudeM04PointerKey(tc.victim.body.token),
		bodyKey:    claudeM04BodyKey(tc.victim.body.token, 1),
		pointer:    bytes.Clone(pointer), body: bytes.Clone(tc.body.raw),
	}
	store.AccountsAdapter = f
	t.Cleanup(func() { store.AccountsAdapter = base })
	sameRead := claudeM04Snapshot(t, store, keys)
	return f, func(label string) {
		t.Helper()
		sameRead(label)
		sameReal(label)
		require.Equal(t, pointer, f.pointer, label)
		require.Equal(t, tc.body.raw, f.body, label)
	}
}

func (s *fresh20M04ReadFixture) observedIdentity(t *testing.T, run func() error) {
	t.Helper()
	pointers, bodies := s.pointerReads, s.bodyReads
	err := run()
	require.True(t, err == errCEBBody, "expected exact decoder sentinel, got %v", err)
	require.EqualError(t, err, errCEBBody.Error())
	// The missing-replica and pointer-hash branches cannot satisfy this.
	require.Greater(t, s.pointerReads, pointers, "pointer must have been read")
	require.Greater(t, s.bodyReads, bodies, "body must have been read")
}

func (s *fresh20M04ReadFixture) observedPointerRefusal(t *testing.T, run func() error) {
	t.Helper()
	pointers, bodies := s.pointerReads, s.bodyReads
	err := run()
	require.True(t, err == errCurrentLocalDependency, "expected exact current dependency sentinel, got %v", err)
	require.EqualError(t, err, errCurrentLocalDependency.Error())
	require.Greater(t, s.pointerReads, pointers)
	require.Equal(t, bodies, s.bodyReads, "different expected hash refuses before opening body")
}

func TestQualFresh20SP235M04IndependentGateReaderIdentity(t *testing.T) {
	a, b := claudeM04Pair(t, nil)
	for _, tc := range claudeM04Cases(t, a, b, nil) {
		t.Run(tc.name, func(t *testing.T) {
			store := qualRegistrationStore(t, 0)
			gate := sp238Gate(t, store)
			tc.owner.install(t, gate, -1)
			_, err := store.Commit()
			require.NoError(t, err)
			fixture, same := fresh20M04HistoricalObservation(t, store, gate, tc)
			claudeM04ReadsBack(t, gate, tc.owner, same)

			readEpoch := func() error {
				h, dependency, e := gate.VerifyCurrentEpoch(tc.victim.body.token, 1)
				require.Nil(t, h)
				require.Nil(t, dependency)
				return e
			}
			fixture.observedIdentity(t, readEpoch)
			same("epoch read")
			fixture.observedIdentity(t, func() error {
				return gate.VerifyCurrent(tc.victim.body.token, 1, tc.body.hash, tc.body.commitment(t))
			})
			same("exact current read")
			fixture.observedPointerRefusal(t, func() error {
				return gate.VerifyCurrent(tc.victim.body.token, 1, tc.victim.hash, tc.victim.commitment(t))
			})
			same("own hash against present conflicting pointer")
			claudeM04ReadsBack(t, gate, tc.owner, same)
			fixture.observedIdentity(t, readEpoch)
			same("repeated epoch read")
		})
	}
}

func TestQualFresh20SP235M04IndependentLifecycleReaderIdentity(t *testing.T) {
	shape := claudeM04Shape(t)
	a, b := claudeM04Pair(t, shape)
	for _, tc := range claudeM04Cases(t, a, b, shape) {
		t.Run(tc.name, func(t *testing.T) {
			n := claudeM04Node(t, tc.owner)
			claudeM04Replica(t, n, tc.victim)
			_, err := n.store.Commit()
			require.NoError(t, err)
			fixture, same := fresh20M04HistoricalObservation(t, n.store, n.gate, tc)
			claudeM04Reads(t, n, tc.owner, same)

			calls := 0
			outputs := len(n.boundary.outputs)
			fixture.observedIdentity(t, func() error {
				return n.boundary.Execute(func() (*vmcommon.VMOutput, error) {
					return n.reader.withCurrent(n.context, tc.victim.body.token, 1, tc.body.hash, sp238SOk(&calls, nil))
				})
			})
			require.Zero(t, calls)
			require.Len(t, n.boundary.outputs, outputs)
			same("lifecycle refusal")
			fixture.observedPointerRefusal(t, func() error {
				return n.boundary.Execute(func() (*vmcommon.VMOutput, error) {
					return n.reader.withCurrent(n.context, tc.victim.body.token, 1, tc.victim.hash, sp238SOk(&calls, nil))
				})
			})
			require.Zero(t, calls)
			require.Len(t, n.boundary.outputs, outputs)
			same("lifecycle own hash against present conflicting pointer")
			claudeM04Reads(t, n, tc.owner, same)
		})
	}
}
