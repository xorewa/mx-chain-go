package drwa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// TEST ONLY independent retained record supplier. It deliberately returns
// the stored record rather than constructing one from the requested binding.
type entry280Records struct {
	record  syntheticInitialSupplySelectionRecord
	err     error
	onRead  func()
	lastKey syntheticInitialSupplySelectionKey
}

func (r *entry280Records) IsInterfaceNil() bool { return r == nil }
func (r *entry280Records) ReadCurrentSyntheticInitialSupplySelection(_ *HeaderTimeContext, key syntheticInitialSupplySelectionKey) (syntheticInitialSupplySelectionRecord, error) {
	r.lastKey = key
	if r.onRead != nil {
		r.onRead()
	}
	return r.record, r.err
}

func entry280Fixture(t *testing.T, capRaw []byte) (*claudeF09P3World, *nativeInitialSupplyBoundAction, *HeaderTimeContext, *entry280Records, nativeInitialSupplyProfileBinding) {
	t.Helper()
	// Owner 211's existing public fixture, not an appointment. Programme 2
	// is the selected C01 preserve-and-close programme.
	raw, err := os.ReadFile("testdata/sp2_38_owner211_public_bootstrap_rosters.json")
	require.NoError(t, err)
	var public struct {
		Origin string `json:"origin_public_address_hex"`
	}
	require.NoError(t, json.Unmarshal(raw, &public))
	origin, err := hex.DecodeString(public.Origin)
	require.NoError(t, err)
	w := claudeF09P3NewWorldForProgramme(t, capRaw, "synthetic-sp2-03-programme-2", func(c *cebBody) {
		c.supplyOrigin = origin
		c.supplyOriginShard = sp238SCoordinator(t, 0).ComputeId(origin)
	})
	r := &entry280Records{}
	b := claudeF09P3Bound(t, w, &syntheticInitialSupplyActionSelection{records: r})
	hook, _ := qualT42Hook(t, w.store, w.view().supplyOriginShard, true)
	header, end := qualT42Install(t, hook, w.view().supplyOriginShard, 1500)
	t.Cleanup(end)
	facts := w.facts()
	scope, err := w.gate.codec.frame(facts.control.NetworkDomain, w.owner, w.programme)
	require.NoError(t, err)
	binding, err := readNativeInitialSupplyProfileBinding(w.current, facts.ceb, w.view(), facts.control, scope, b.digest)
	require.NoError(t, err)
	hash, _ := header.HeaderIdentity()
	r.record = syntheticInitialSupplySelectionRecord{
		key:           syntheticInitialSupplySelectionKey{bytes.Clone(scope), bytes.Clone(w.view().token), bytes.Clone(w.view().cebHash), bytes.Clone(b.digest), w.view().cebEpoch},
		ownerDecision: 280,
		profile:       cloneInitialSupplyProfileBinding(binding).manifestProfile.reference,
		certificate:   certificateLimits{members: 10, bytes: 2048, lifetime: 596000},
		capAvailable:  true, capBytes: bytes.Clone(capRaw), leafVersion: core.AutoBalanceEnabled,
		assessment: syntheticInitialSupplyOwnership{headerHash: hash, origin: bytes.Clone(w.view().supplyOrigin),
			policyVersion: 1, recordVersion: 1, supplyVersion: 1, quantity: big.NewInt(20),
			beforeSupply: big.NewInt(0), afterSupply: big.NewInt(20),
			beforeInvestorUnits: big.NewInt(0), afterInvestorUnits: big.NewInt(0), reconciled: true},
	}
	return w, b, header, r, binding
}

func TestQualR24SP249Entry280SelectedAction(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
		cap  *big.Int
	}{
		{"unconfigured", nil, nil},
		{"zero", []byte{0}, big.NewInt(0)},
		{"configured", []byte{1, 0}, big.NewInt(256)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, b, header, r, binding := entry280Fixture(t, tc.raw)
			root, journal := qualSP224State(t, w.store)
			require.NoError(t, b.VerifyCurrentC01SupplyProfile(header, binding))
			p, err := b.compose(header, w.view(), w.facts())
			require.NoError(t, err)
			if tc.cap == nil {
				require.Nil(t, p.cumulativeCap)
			} else {
				require.NotNil(t, p.cumulativeCap)
				require.Zero(t, tc.cap.Cmp(p.cumulativeCap))
			}
			require.Equal(t, r.record.certificate, p.limits)
			require.Equal(t, core.AutoBalanceEnabled, *p.leafVersion)
			require.True(t, p.ownershipClear)
			require.True(t, p.profileResolved)
			require.Equal(t, r.record.key, r.lastKey)
			require.Nil(t, w.ingress.policy)
			require.Nil(t, w.ingress.programme)
			after, entries := qualSP224State(t, w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, entries)
			selected, err := b.owner.selection.SelectedInitialSupplyProfile(header, binding)
			require.NoError(t, err)
			selected.ID[0] ^= 1
			require.Equal(t, binding.manifestProfile.reference, r.record.profile)
		})
	}
}

func TestQualR24SP249Entry280ProfileRefusals(t *testing.T) {
	w, b, header, reader, binding := entry280Fixture(t, []byte{1})
	original := reader.record
	for name, change := range map[string]func(*syntheticInitialSupplySelectionRecord){
		"no ballot":    func(r *syntheticInitialSupplySelectionRecord) { r.ownerDecision = 0 },
		"scope":        func(r *syntheticInitialSupplySelectionRecord) { r.key.scope = []byte("other") },
		"token":        func(r *syntheticInitialSupplySelectionRecord) { r.key.token = []byte("other") },
		"epoch":        func(r *syntheticInitialSupplySelectionRecord) { r.key.epoch++ },
		"CEB hash":     func(r *syntheticInitialSupplySelectionRecord) { r.key.cebHash = []byte("other") },
		"digest":       func(r *syntheticInitialSupplySelectionRecord) { r.key.digest = []byte("other") },
		"kind":         func(r *syntheticInitialSupplySelectionRecord) { r.profile.Kind = []byte("synthetic-supply-policy") },
		"id":           func(r *syntheticInitialSupplySelectionRecord) { r.profile.ID = []byte("other") },
		"version":      func(r *syntheticInitialSupplySelectionRecord) { r.profile.Version = []byte("other") },
		"profile hash": func(r *syntheticInitialSupplySelectionRecord) { r.profile.Hash = []byte("other") },
	} {
		t.Run(name, func(t *testing.T) {
			reader.record = original
			change(&reader.record)
			require.ErrorIs(t, b.VerifyCurrentC01SupplyProfile(header, binding), errInitialSupplyActionSelectionUnavailable)
			p, err := b.compose(header, w.view(), w.facts())
			require.Error(t, err)
			require.False(t, p.profileResolved)
		})
	}
	reader.record = original
	reader.err = errors.New("TEST ONLY absent record")
	require.ErrorIs(t, b.VerifyCurrentC01SupplyProfile(header, binding), reader.err)
	reader.err = nil
	reader.record = syntheticInitialSupplySelectionRecord{}
	require.Error(t, b.VerifyCurrentC01SupplyProfile(header, binding))
	require.True(t, (*syntheticInitialSupplyActionSelection)(nil).IsInterfaceNil())
	require.False(t, b.owner.selection.IsInterfaceNil())
	for _, owner := range []*syntheticInitialSupplyActionSelection{nil, {}, {records: (*entry280Records)(nil)}} {
		_, err := owner.SelectedInitialSupplyProfile(header, binding)
		require.ErrorIs(t, err, errInitialSupplyActionSelectionUnavailable)
	}
	reader.record = original
	for name, change := range map[string]func(*nativeInitialSupplyProfileBinding){
		"empty scope":    func(b *nativeInitialSupplyProfileBinding) { b.scope = nil },
		"empty token":    func(b *nativeInitialSupplyProfileBinding) { b.view.token = nil },
		"zero epoch":     func(b *nativeInitialSupplyProfileBinding) { b.view.cebEpoch = 0 },
		"empty CEB hash": func(b *nativeInitialSupplyProfileBinding) { b.view.cebHash = nil },
		"empty digest":   func(b *nativeInitialSupplyProfileBinding) { b.digest = nil },
		"wrong shard":    func(b *nativeInitialSupplyProfileBinding) { b.view.supplyOriginShard++ },
	} {
		t.Run(name, func(t *testing.T) {
			copyBinding := cloneInitialSupplyProfileBinding(binding)
			change(&copyBinding)
			_, err := b.owner.selection.SelectedInitialSupplyProfile(header, copyBinding)
			require.Error(t, err)
		})
	}
	_, err := b.owner.selection.SelectedInitialSupplyProfile(nil, binding)
	require.Error(t, err)
	reader.err = errors.New("TEST ONLY absent action record")
	_, err = b.owner.selection.SelectedInitialSupplyAction(header, binding, nil, big.NewInt(20), 32)
	require.ErrorIs(t, err, reader.err)
}

func TestQualR24SP249Entry280ActionRefusals(t *testing.T) {
	for name, change := range map[string]func(*syntheticInitialSupplySelectionRecord){
		"PS2 members +1":             func(r *syntheticInitialSupplySelectionRecord) { r.certificate.members++ },
		"PS2 bytes +1":               func(r *syntheticInitialSupplySelectionRecord) { r.certificate.bytes++ },
		"PS2 lifetime +1":            func(r *syntheticInitialSupplySelectionRecord) { r.certificate.lifetime++ },
		"PS2 absent":                 func(r *syntheticInitialSupplySelectionRecord) { r.certificate = certificateLimits{} },
		"PS3 unavailable":            func(r *syntheticInitialSupplySelectionRecord) { r.capAvailable = false },
		"PS3 CEB disagreement":       func(r *syntheticInitialSupplySelectionRecord) { r.capBytes = []byte{2} },
		"PS4 NotSpecified":           func(r *syntheticInitialSupplySelectionRecord) { r.leafVersion = core.NotSpecified },
		"PS4 unknown":                func(r *syntheticInitialSupplySelectionRecord) { r.leafVersion = core.TrieNodeVersion(255) },
		"PS5 inbound":                func(r *syntheticInitialSupplySelectionRecord) { r.assessment.pendingInbound = true },
		"PS5 investor acquisition":   func(r *syntheticInitialSupplySelectionRecord) { r.assessment.afterInvestorUnits = big.NewInt(1) },
		"PS5 investor release":       func(r *syntheticInitialSupplySelectionRecord) { r.assessment.beforeInvestorUnits = big.NewInt(1) },
		"PS5 unavailable units":      func(r *syntheticInitialSupplySelectionRecord) { r.assessment.beforeInvestorUnits = nil },
		"PS5 unavailable post units": func(r *syntheticInitialSupplySelectionRecord) { r.assessment.afterInvestorUnits = nil },
		"PS5 unknown supply":         func(r *syntheticInitialSupplySelectionRecord) { r.assessment.beforeSupply = nil },
		"PS5 nonzero pre supply":     func(r *syntheticInitialSupplySelectionRecord) { r.assessment.beforeSupply = big.NewInt(1) },
		"PS5 zero post supply":       func(r *syntheticInitialSupplySelectionRecord) { r.assessment.afterSupply = big.NewInt(0) },
		"PS5 unknown post supply":    func(r *syntheticInitialSupplySelectionRecord) { r.assessment.afterSupply = nil },
		"PS5 incorrect quantity":     func(r *syntheticInitialSupplySelectionRecord) { r.assessment.quantity = big.NewInt(21) },
		"PS5 unknown quantity":       func(r *syntheticInitialSupplySelectionRecord) { r.assessment.quantity = nil },
		"PS5 wrong header":           func(r *syntheticInitialSupplySelectionRecord) { r.assessment.headerHash = []byte("other") },
		"PS5 wrong origin":           func(r *syntheticInitialSupplySelectionRecord) { r.assessment.origin = []byte("other") },
		"PS5 policy unknown":         func(r *syntheticInitialSupplySelectionRecord) { r.assessment.policyVersion = 0 },
		"PS5 record unknown":         func(r *syntheticInitialSupplySelectionRecord) { r.assessment.recordVersion = 0 },
		"PS5 supply version unknown": func(r *syntheticInitialSupplySelectionRecord) { r.assessment.supplyVersion = 0 },
		"PS5 unresolved attribution": func(r *syntheticInitialSupplySelectionRecord) { r.assessment.reconciled = false },
	} {
		t.Run(name, func(t *testing.T) {
			w, b, header, r, _ := entry280Fixture(t, []byte{1})
			change(&r.record)
			p, err := b.compose(header, w.view(), w.facts())
			require.Error(t, err)
			require.False(t, p.ownershipClear)
			require.Nil(t, w.ingress.policy)
		})
	}
}

func TestQualR24SP249Entry280CapEncoding(t *testing.T) {
	for _, tc := range []struct {
		name      string
		raw       []byte
		available bool
		width     int
		want      *big.Int
		refuse    bool
	}{
		{"empty", []byte{}, true, 1, nil, false},
		{"missing", nil, false, 1, nil, true},
		{"unavailable nonempty", []byte{1}, false, 1, nil, true},
		{"zero", []byte{0}, true, 1, big.NewInt(0), false},
		{"leading zero", []byte{0, 1}, true, 2, nil, true},
		{"two zeros", []byte{0, 0}, true, 2, nil, true},
		{"width maximum", []byte{255}, true, 1, big.NewInt(255), false},
		{"width exceeded", []byte{1, 0}, true, 1, nil, true},
		{"unknown width", nil, true, 0, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeSyntheticInitialSupplyCap(tc.raw, tc.available, tc.width)
			if tc.refuse {
				require.ErrorIs(t, err, errSupplyAccounting)
				require.Nil(t, got)
			} else {
				require.NoError(t, err)
				if tc.want == nil {
					require.Nil(t, got)
				} else {
					require.NotNil(t, got)
					require.Zero(t, tc.want.Cmp(got))
				}
			}
		})
	}
	w, b, header, r, _ := entry280Fixture(t, nil)
	r.record.capAvailable = false
	p, err := b.compose(header, w.view(), w.facts())
	require.Error(t, err)
	require.False(t, p.ownershipClear)
}

// A fresh assessment is required at every action-policy read, including
// the read at the native writer boundary. Prior success is not cached.
func TestQualR24SP249Entry280Reassess(t *testing.T) {
	w, b, header, r, binding := entry280Fixture(t, []byte{100})
	p, err := b.compose(header, w.view(), w.facts())
	require.NoError(t, err)
	require.NoError(t, checkSupplyActionPolicy(b.body, w.view(), p))
	require.NoError(t, certificateWindow(1500, 1500, 1500+p.limits.lifetime, p.limits.lifetime))
	require.Error(t, certificateWindow(1500, 1500, 1501+p.limits.lifetime, p.limits.lifetime))
	r.record.assessment.pendingInbound = true
	p, err = b.compose(header, w.view(), w.facts())
	require.Error(t, err)
	require.False(t, p.ownershipClear)
	r.record.assessment.pendingInbound = false
	hook, _ := qualT42Hook(t, w.store, w.view().supplyOriginShard, true)
	next, end := qualT42Install(t, hook, w.view().supplyOriginShard, 1501)
	// The profile choice survives within the same configuration epoch,
	// but an assessment from the preceding header does not.
	require.NoError(t, b.VerifyCurrentC01SupplyProfile(next, binding))
	p, err = b.compose(next, w.view(), w.facts())
	require.Error(t, err)
	require.False(t, p.ownershipClear)
	hash, _ := next.HeaderIdentity()
	r.record.assessment.headerHash = hash
	p, err = b.compose(next, w.view(), w.facts())
	require.NoError(t, err)
	require.True(t, p.ownershipClear)
	// Even a successful retained-record lookup cannot outlive the live
	// evaluated-header lease.
	r.onRead = end
	require.Error(t, b.VerifyCurrentC01SupplyProfile(next, binding))
}
