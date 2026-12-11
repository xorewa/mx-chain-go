package drwa

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeVM "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Labelled synthetic component-only supplier; not an authentication or
// competent authority implementation. The independently supplied observations
// must still match the real retained CEB, canonical record and evaluated time.
type qualR24FirstSupplyProgrammeEvidence struct {
	t            *testing.T
	view         lifecycleReadView
	digest, hash []byte
	header       *HeaderTimeContext
	value        syntheticFirstSupplyProgrammeEvidence
	err          error
	onRead       func()
}

func (s *qualR24FirstSupplyProgrammeEvidence) IsInterfaceNil() bool { return s == nil }
func (s *qualR24FirstSupplyProgrammeEvidence) ReadCurrentFirstSupplyProgrammeEvidence(h *HeaderTimeContext, view lifecycleReadView, digest, hash []byte) (syntheticFirstSupplyProgrammeEvidence, error) {
	require.Same(s.t, s.header, h)
	require.Equal(s.t, s.view, view)
	require.Equal(s.t, s.digest, digest)
	require.Equal(s.t, s.hash, hash)
	if s.onRead != nil {
		s.onRead()
	}
	return s.value, s.err
}

// O255 T01/T02 preserve each of the six fixed closure plans, independently
// selected from the declared catalogue. O199 public manifest line 18
// supplies the exact first-FT Programme 2 origin, never private material.
func qualR24P3SelectedPlan(i int) string {
	return [...]string{"", "burn-and-retire", "preserve-and-close", "burn-and-retire", "preserve-and-close", "burn-and-retire", "preserve-and-close"}[i]
}

func qualR24P3SelectedOrigin(t *testing.T, i int) []byte {
	t.Helper()
	if i != 2 {
		return nil
	}
	origin, err := hex.DecodeString("4bee7444875488423d448d81cfe065d6132f5b4eda1c26b81bd1355d95940e3b")
	require.NoError(t, err)
	return origin
}

type qualR24P3CandidateFixture struct {
	store       *qualNativeStore
	gate        *LocalDependencyGate
	owner       *syntheticFirstSupplyProgrammeOwner
	supplier    *qualR24FirstSupplyProgrammeEvidence
	header      *HeaderTimeContext
	end         func()
	view        lifecycleReadView
	state       initializedSupplyState
	raw, digest []byte
	body        supplyActionBody
	input       *vmcommon.ContractCallInput
	e           syntheticFirstSupplyProgrammeEvidence
	required    supplyFactor
}

func qualR24P3Candidate(t *testing.T, i int, plan string, origin []byte) qualR24P3CandidateFixture {
	t.Helper()
	programme := fmt.Sprintf("synthetic-sp2-03-programme-%d", i)
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	profile, ref, err := encodeSyntheticSupplyProfile(gate.codec, programme, 1)
	require.NoError(t, err)
	ceb := sp238NewCEB(t, sp238SToken, registrationGenesisEpoch, plan, func(b *cebBody) {
		b.programID = []byte(programme)
		b.dependencies = append(b.dependencies, ref)
		b.tokenType = uint32(core.Fungible)
		if origin != nil {
			b.supplyOrigin = bytes.Clone(origin)
		}
	})
	for index, r := range ceb.references {
		if string(r.Kind) == syntheticSupplyPolicyKind {
			ceb.materials[index] = profile
		}
	}
	ceb.install(t, gate, -1)
	_, err = store.Commit()
	require.NoError(t, err)
	hook, _ := qualT42Hook(t, store, ceb.body.supplyOriginShard, true)
	header, end := qualT42Install(t, hook, ceb.body.supplyOriginShard, 100)
	headerHash, _ := header.HeaderIdentity()
	view := lifecycleReadView{token: ceb.body.token, cebHash: ceb.hash, cebEpoch: ceb.body.epoch, tokenType: uint32(core.Fungible),
		supplyOrigin: ceb.body.supplyOrigin, supplyOriginShard: ceb.body.supplyOriginShard, activation: "Active", lifecycle: "SETUP", closurePlan: ceb.body.closurePlan}
	records, err := newRootLeafRecords(gate.current.codec, 32)
	require.NoError(t, err)
	state := initializedSupplyState{token: view.token, family: core.Fungible, origin: view.supplyOrigin, originShard: view.supplyOriginShard,
		accounting: &supplyAccounting{cumulativeIssued: big.NewInt(0), liveSupply: big.NewInt(0)}}
	raw, err := records.encodeSupplyRecord(&state)
	require.NoError(t, err)
	body := supplyActionBody{class: supplyOrdinaryIncrease, function: core.BuiltInFunctionESDTLocalMint,
		token: view.token, cebHash: view.cebHash, origin: view.supplyOrigin, epoch: view.cebEpoch, family: view.tokenType,
		quantity: big.NewInt(5), validFrom: 90, validUntil: 110, evidence: gate.codec.hasher.Compute("synthetic P3 evidence")}
	input := &vmcommon.ContractCallInput{Function: body.function, RecipientAddr: body.origin,
		VMInput: vmcommon.VMInput{CallerAddr: body.origin, CallType: nativeVM.DirectCall, CallValue: big.NewInt(0), Arguments: [][]byte{body.token, {5}}}}
	digest, err := exactSupplyBody(gate.codec, body, input, 32)
	require.NoError(t, err)
	required := supplyFactorB3 | supplyFactorC1 | supplyFactorC4 | supplyFactorD1 | supplyFactorE1
	hash := gate.codec.hasher.Compute(string(raw))
	e := syntheticFirstSupplyProgrammeEvidence{programme: programme, version: 1, scope: []byte("synthetic exact authority scope"), headerHash: headerHash, supplyHash: hash,
		body: body, input: input, facts: syntheticSupplyDirectionFacts{factors: required, tokenRestrictionClear: true, mayReceive: true,
			receiveUnlocked: true, receiptLocusKnown: true, firstP09: i == 2, holderReceiveClear: i == 2, supplyReceiptClear: i != 2}}
	supplier := &qualR24FirstSupplyProgrammeEvidence{t: t, view: view, digest: digest, hash: hash, header: header, value: e}
	owner := &syntheticFirstSupplyProgrammeOwner{current: gate.current, records: records, evidence: supplier}
	return qualR24P3CandidateFixture{store, gate, owner, supplier, header, end, view, state, raw, digest, body, input, e, required}
}

func TestQualR24SP248P3CurrentProgrammeCandidate(t *testing.T) {
	for i := 1; i <= 6; i++ {
		programme := fmt.Sprintf("synthetic-sp2-03-programme-%d", i)
		t.Run(programme, func(t *testing.T) {
			f := qualR24P3Candidate(t, i, qualR24P3SelectedPlan(i), qualR24P3SelectedOrigin(t, i))
			store, gate, header, end, view := f.store, f.gate, f.header, f.end, f.view
			state, raw, body, input, digest, e, required := f.state, f.raw, f.body, f.input, f.digest, f.e, f.required
			owner, supplier, records := f.owner, f.supplier, f.owner.records
			require.Equal(t, qualR24P3SelectedPlan(i), string(view.closurePlan))
			if i == 2 {
				require.Equal(t, qualR24P3SelectedOrigin(t, i), view.supplyOrigin)
				require.EqualValues(t, 1, view.supplyOriginShard)
			}
			root, journal := qualSP224State(t, store)
			root = bytes.Clone(root)
			unchanged := func() {
				t.Helper()
				after, afterJournal := qualSP224State(t, store)
				require.Equal(t, root, after)
				require.Equal(t, journal, afterJournal)
			}
			got, err := owner.assess(header, view, digest, raw)
			require.NoError(t, err)
			require.Equal(t, syntheticFirstSupplyProgrammeAssessment{programme, 1, e.scope, digest,
				ordinarySupplyFactorTable{required, supplyFactorC2 | supplyFactorC3}}, got)
			got.scope[0] ^= 1
			got.digest[0] ^= 1
			require.Equal(t, []byte("synthetic exact authority scope"), e.scope)
			require.Equal(t, digest, supplier.digest)
			require.False(t, owner.IsInterfaceNil())
			require.True(t, (*syntheticFirstSupplyProgrammeOwner)(nil).IsInterfaceNil())
			// Even a complete synthetic assessment must not emit a successful
			// native programme observation while the operational HOLD remains.
			obs, err := owner.VerifySupplyProgramme(header, view, digest, raw)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, supplyProgrammeObservation{}, obs)
			unchanged()

			refuseWith := func(o *syntheticFirstSupplyProgrammeOwner, h *HeaderTimeContext, v lifecycleReadView, d, r []byte, want error) {
				t.Helper()
				got, err := o.assess(h, v, d, r)
				require.Error(t, err)
				require.ErrorIs(t, err, want)
				require.True(t, err == want, "exact assessment refusal")
				require.Equal(t, syntheticFirstSupplyProgrammeAssessment{}, got)
				unchanged()
				obs, err := o.VerifySupplyProgramme(h, v, d, r)
				require.Error(t, err)
				require.ErrorIs(t, err, want)
				require.True(t, err == want, "exact programme refusal")
				require.Equal(t, supplyProgrammeObservation{}, obs)
				unchanged()
			}
			refuse := func(o *syntheticFirstSupplyProgrammeOwner, h *HeaderTimeContext, v lifecycleReadView, d, r []byte) {
				t.Helper()
				refuseWith(o, h, v, d, r, errSupplyAccounting)
			}
			for _, test := range []struct {
				name   string
				change func(*syntheticFirstSupplyProgrammeEvidence)
			}{
				{"wrong header", func(e *syntheticFirstSupplyProgrammeEvidence) { e.headerHash = nil }},
				{"wrong origin record", func(e *syntheticFirstSupplyProgrammeEvidence) { e.supplyHash = nil }},
				{"empty scope", func(e *syntheticFirstSupplyProgrammeEvidence) { e.scope = nil }},
				{"wrong programme", func(e *syntheticFirstSupplyProgrammeEvidence) { e.programme = "outside catalogue" }},
				{"stale version", func(e *syntheticFirstSupplyProgrammeEvidence) { e.version = 2 }},
				{"wrong class", func(e *syntheticFirstSupplyProgrammeEvidence) { e.body.class = supplyOrdinaryDecrease }},
				{"wrong function", func(e *syntheticFirstSupplyProgrammeEvidence) { e.body.function = core.BuiltInFunctionESDTLocalBurn }},
				{"wrong token", func(e *syntheticFirstSupplyProgrammeEvidence) { e.body.token = []byte("OTHER-abcdef") }},
				{"wrong family", func(e *syntheticFirstSupplyProgrammeEvidence) { e.body.family = uint32(core.DynamicNFT) }},
				{"wrong epoch", func(e *syntheticFirstSupplyProgrammeEvidence) { e.body.epoch++ }},
				{"wrong CEB", func(e *syntheticFirstSupplyProgrammeEvidence) { e.body.cebHash = nil }},
				{"wrong origin", func(e *syntheticFirstSupplyProgrammeEvidence) { e.body.origin = nil }},
				{"wrong nonce", func(e *syntheticFirstSupplyProgrammeEvidence) { e.body.nonce++ }},
				{"wrong action nonce", func(e *syntheticFirstSupplyProgrammeEvidence) { e.body.actionNonce++ }},
				{"early", func(e *syntheticFirstSupplyProgrammeEvidence) { e.body.validFrom = 101 }},
				{"expired", func(e *syntheticFirstSupplyProgrammeEvidence) { e.body.validUntil = 99 }},
				{"different digest", func(e *syntheticFirstSupplyProgrammeEvidence) {
					e.body.evidence = gate.codec.hasher.Compute("different action")
				}},
				{"missing native input", func(e *syntheticFirstSupplyProgrammeEvidence) { e.input = nil }},
				{"wrong receipt locus", func(e *syntheticFirstSupplyProgrammeEvidence) { e.facts.firstP09 = !e.facts.firstP09 }},
				{"unknown receipt locus", func(e *syntheticFirstSupplyProgrammeEvidence) { e.facts.receiptLocusKnown = false }},
				{"unproved holder receipt", func(e *syntheticFirstSupplyProgrammeEvidence) {
					if i == 2 {
						e.facts.holderReceiveClear = false
					} else {
						e.facts.supplyReceiptClear = false
					}
				}},
				{"not allowed to receive", func(e *syntheticFirstSupplyProgrammeEvidence) { e.facts.mayReceive = false }},
				{"restriction unknown", func(e *syntheticFirstSupplyProgrammeEvidence) { e.facts.tokenRestrictionClear = false }},
				{"locked", func(e *syntheticFirstSupplyProgrammeEvidence) { e.facts.receiveUnlocked = false }},
			} {
				t.Run(test.name, func(t *testing.T) {
					supplier.value = e
					test.change(&supplier.value)
					refuse(owner, header, view, digest, raw)
				})
			}
			// A L3119: selected factor sensitivity, independent of receipt,
			// lifecycle, token restrictions and all other selected factors.
			for _, factor := range []struct {
				name string
				mask supplyFactor
			}{
				{"B3", supplyFactorB3}, {"C1", supplyFactorC1}, {"C4", supplyFactorC4}, {"D1", supplyFactorD1}, {"E1", supplyFactorE1},
			} {
				t.Run("missing "+factor.name, func(t *testing.T) {
					supplier.value = e
					supplier.value.facts.factors &^= factor.mask
					refuse(owner, header, view, digest, raw)
					supplier.value = e
					got, err := owner.assess(header, view, digest, raw)
					require.NoError(t, err)
					require.Equal(t, required, got.factors.required)
				})
			}
			supplier.value = e
			supplier.err = errCurrentLocalDependency
			refuseWith(owner, header, view, digest, raw, errCurrentLocalDependency)
			supplier.err = nil
			// Digest can correctly commit a semantically wrong FT quantity or
			// argument count. The component must reject that even though the
			// commitment and evidence supplier agree.
			for _, args := range [][][]byte{{body.token, {6}}, {body.token}, {body.token, bytes.Repeat([]byte{5}, 33)}} {
				wrong := cloneDirectInput(input)
				wrong.Arguments = args
				otherDigest, err := exactSupplyBody(gate.codec, body, wrong, 32)
				require.NoError(t, err)
				supplier.digest = otherDigest
				supplier.value.input = wrong
				refuse(owner, header, view, otherDigest, raw)
			}
			supplier.digest, supplier.value = digest, e
			// Refuse native states that cannot describe the exact first mint.
			for _, accounting := range []*supplyAccounting{
				{cumulativeIssued: big.NewInt(0), liveSupply: big.NewInt(0), nextSupplyNonce: 1},
				{cumulativeIssued: big.NewInt(1), liveSupply: big.NewInt(0)},
				{cumulativeIssued: big.NewInt(1), liveSupply: big.NewInt(1)},
			} {
				state.accounting = accounting
				bad, err := records.encodeSupplyRecord(&state)
				require.NoError(t, err)
				refuse(owner, header, view, digest, bad)
			}
			refuse(owner, header, view, digest, nil)
			refuseWith(owner, nil, view, digest, raw, ErrInactiveHeaderTime)
			refuse(owner, header, view, nil, raw)
			for _, field := range []struct {
				change func(*lifecycleReadView)
				want   error
			}{
				{func(v *lifecycleReadView) { v.activation = "WindDownDeny" }, errSupplyAccounting},
				{func(v *lifecycleReadView) { v.lifecycle = "OPEN" }, errSupplyAccounting},
				{func(v *lifecycleReadView) { v.tokenType = uint32(core.DynamicNFT) }, errSupplyAccounting},
				{func(v *lifecycleReadView) { v.cebEpoch++ }, errSupplyAccounting},
				{func(v *lifecycleReadView) { v.supplyOriginShard++ }, errGovernedActionTime},
			} {
				bad := cloneLifecycleReadView(view)
				field.change(&bad)
				refuseWith(owner, header, bad, digest, raw, field.want)
			}
			// A claimed closure plan different from the retained current CEB
			// cannot be made current by the test supplier echoing the view.
			wrongView := cloneLifecycleReadView(view)
			wrongView.closurePlan = []byte(qualR24P3OtherPlan(string(view.closurePlan)))
			supplier.view = wrongView
			refuse(owner, header, wrongView, digest, raw)
			supplier.view = view
			refuse(nil, header, view, digest, raw)
			refuse(&syntheticFirstSupplyProgrammeOwner{}, header, view, digest, raw)
			noSupplier := *owner
			noSupplier.evidence = nil
			refuse(&noSupplier, header, view, digest, raw)
			supplier.onRead = end
			refuseWith(owner, header, view, digest, raw, ErrInactiveHeaderTime)
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

// Each entry point must independently encounter the end of the native
// evaluated-header lifetime during its evidence read, not inherit the inactive
// context left behind by a previous refusal. The timestamp itself is immutable.
func TestQualR24SP248P3IndependentMidReadExpiry(t *testing.T) {
	for i := 1; i <= 6; i++ {
		for _, verify := range []bool{false, true} {
			name := "assessment"
			if verify {
				name = "verification"
			}
			t.Run(fmt.Sprintf("programme-%d/%s", i, name), func(t *testing.T) {
				f := qualR24P3Candidate(t, i, qualR24P3SelectedPlan(i), qualR24P3SelectedOrigin(t, i))
				root, journal := qualSP224State(t, f.store)
				root = bytes.Clone(root)
				unchanged := func() {
					t.Helper()
					after, afterJournal := qualSP224State(t, f.store)
					require.Equal(t, root, after)
					require.Equal(t, journal, afterJournal)
				}

				// With the same evidence and context still active, prove the
				// assessment is accepted and the operational HOLD remains.
				got, err := f.owner.assess(f.header, f.view, f.digest, f.raw)
				require.NoError(t, err)
				require.Equal(t, syntheticFirstSupplyProgrammeAssessment{f.e.programme, 1, f.e.scope, f.digest,
					ordinarySupplyFactorTable{f.required, supplyFactorC2 | supplyFactorC3}}, got)
				unchanged()
				obs, err := f.owner.VerifySupplyProgramme(f.header, f.view, f.digest, f.raw)
				require.True(t, err == errSupplyAccounting)
				require.Equal(t, supplyProgrammeObservation{}, obs)
				unchanged()

				at, err := governedTimeAt(f.header, f.view.supplyOriginShard)
				require.NoError(t, err)
				require.Equal(t, HeaderMilliseconds(100), at)
				reads := 0
				f.supplier.onRead = func() {
					reads++
					// The read has actually been entered with a live context.
					// Return the same valid evidence, not a supplier error.
					at, err := governedTimeAt(f.header, f.view.supplyOriginShard)
					require.NoError(t, err)
					require.Equal(t, HeaderMilliseconds(100), at)
					require.NoError(t, f.supplier.err)
					f.end()
					at, err = governedTimeAt(f.header, f.view.supplyOriginShard)
					require.True(t, err == ErrInactiveHeaderTime)
					require.Zero(t, at)
				}
				if verify {
					obs, err = f.owner.VerifySupplyProgramme(f.header, f.view, f.digest, f.raw)
					require.True(t, err == ErrInactiveHeaderTime)
					require.Equal(t, supplyProgrammeObservation{}, obs)
				} else {
					got, err = f.owner.assess(f.header, f.view, f.digest, f.raw)
					require.True(t, err == ErrInactiveHeaderTime)
					require.Equal(t, syntheticFirstSupplyProgrammeAssessment{}, got)
				}
				require.Equal(t, 1, reads)
				unchanged()
			})
		}
	}
}

func qualR24P3OtherPlan(plan string) string {
	if plan == "burn-and-retire" {
		return "preserve-and-close"
	}
	return "burn-and-retire"
}

// Even a coherent CEB, origin record, action digest and labelled evidence
// cannot change the selected programme's closure or fixed public P2 origin.
func TestQualR24SP248P3CatalogueCorrespondence(t *testing.T) {
	for i := 1; i <= 6; i++ {
		t.Run(fmt.Sprintf("programme-%d/other-closure", i), func(t *testing.T) {
			f := qualR24P3Candidate(t, i, qualR24P3OtherPlan(qualR24P3SelectedPlan(i)), qualR24P3SelectedOrigin(t, i))
			root, journal := qualSP224State(t, f.store)
			got, err := f.owner.assess(f.header, f.view, f.digest, f.raw)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, syntheticFirstSupplyProgrammeAssessment{}, got)
			obs, err := f.owner.VerifySupplyProgramme(f.header, f.view, f.digest, f.raw)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, supplyProgrammeObservation{}, obs)
			after, afterJournal := qualSP224State(t, f.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
	t.Run("programme-2/other-origin", func(t *testing.T) {
		f := qualR24P3Candidate(t, 2, qualR24P3SelectedPlan(2), bytes.Repeat([]byte{7}, 32))
		root, journal := qualSP224State(t, f.store)
		got, err := f.owner.assess(f.header, f.view, f.digest, f.raw)
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Equal(t, syntheticFirstSupplyProgrammeAssessment{}, got)
		obs, err := f.owner.VerifySupplyProgramme(f.header, f.view, f.digest, f.raw)
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Equal(t, supplyProgrammeObservation{}, obs)
		after, afterJournal := qualSP224State(t, f.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	})
}

// Isolate each equality at the actual retained profile reader, without
// another action or native-record check deciding the outcome first.
func TestQualR24SP248P3CurrentViewSensitivity(t *testing.T) {
	for i := 1; i <= 6; i++ {
		t.Run(fmt.Sprintf("programme-%d", i), func(t *testing.T) {
			f := qualR24P3Candidate(t, i, qualR24P3SelectedPlan(i), qualR24P3SelectedOrigin(t, i))
			view := f.view
			root, journal := qualSP224State(t, f.store)
			read := func(v lifecycleReadView) ([]byte, error) {
				return readCurrentSyntheticSupplyProfileAtView(f.gate.current, view.token, view.cebEpoch, view.cebHash, f.e.programme, f.e.version, &v)
			}
			want, _, err := encodeSyntheticSupplyProfile(f.gate.codec, f.e.programme, f.e.version)
			require.NoError(t, err)
			got, err := read(view)
			require.NoError(t, err)
			require.Equal(t, want, got)
			for _, c := range []struct {
				name   string
				change func(*lifecycleReadView)
			}{
				{"family", func(v *lifecycleReadView) { v.tokenType = uint32(core.DynamicNFT) }},
				{"origin shard", func(v *lifecycleReadView) { v.supplyOriginShard++ }},
				{"origin address", func(v *lifecycleReadView) { v.supplyOrigin = bytes.Clone(v.supplyOrigin); v.supplyOrigin[0] ^= 1 }},
				{"closure plan", func(v *lifecycleReadView) { v.closurePlan = []byte(qualR24P3OtherPlan(string(v.closurePlan))) }},
			} {
				t.Run(c.name, func(t *testing.T) {
					bad := cloneLifecycleReadView(view)
					c.change(&bad)
					got, err := read(bad)
					require.ErrorIs(t, err, errSupplyAccounting)
					require.Nil(t, got)
					got, err = read(view)
					require.NoError(t, err)
					require.Equal(t, want, got)
				})
			}
			after, afterJournal := qualSP224State(t, f.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

// A labelled component fixture, not an admitted supply instruction. Derived
// envelope bytes and the supplier's expected coordinates follow the one
// semantic input under test; neither a stale digest nor the test double's
// own assertions are an acceptable reason for a refusal.
type qualR24P3IsolationCall struct {
	owner syntheticFirstSupplyProgrammeOwner
	view  lifecycleReadView
	raw   []byte
	e     syntheticFirstSupplyProgrammeEvidence
}

func (c qualR24P3IsolationCall) check(t *testing.T, f qualR24P3CandidateFixture, accepted, readsEvidence bool) {
	t.Helper()
	digest, err := exactSupplyBody(f.gate.codec, c.e.body, c.e.input, c.owner.records.maxAmountBytes)
	require.NoError(t, err, "the structural action envelope is consistent")
	_, err = boundSupplyRecord(c.owner.records, c.view, c.raw)
	require.NoError(t, err, "the supplied record binds the supplied view")
	c.e.supplyHash = f.gate.codec.hasher.Compute(string(c.raw))
	f.supplier.view, f.supplier.digest, f.supplier.hash, f.supplier.value = c.view, digest, c.e.supplyHash, c.e
	reads := 0
	f.supplier.onRead = func() { reads++ }
	root, journal := qualSP224State(t, f.store)
	got, err := c.owner.assess(f.header, c.view, digest, c.raw)
	if accepted {
		require.NoError(t, err)
		require.Equal(t, syntheticFirstSupplyProgrammeAssessment{c.e.programme, c.e.version, c.e.scope, digest,
			ordinarySupplyFactorTable{f.required, supplyAllFactors &^ f.required}}, got)
	} else {
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Equal(t, syntheticFirstSupplyProgrammeAssessment{}, got)
	}
	if readsEvidence {
		require.Equal(t, 1, reads)
	} else {
		require.Zero(t, reads, "the early refusal must precede the supplier")
	}
	obs, err := c.owner.VerifySupplyProgramme(f.header, c.view, digest, c.raw)
	require.ErrorIs(t, err, errSupplyAccounting, "the operational HOLD remains even for accepted component assessments")
	require.Equal(t, supplyProgrammeObservation{}, obs)
	after, afterJournal := qualSP224State(t, f.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

func TestQualR24SP248P3IsolatedFirstSupplyChecks(t *testing.T) {
	for i := 1; i <= 6; i++ {
		t.Run(fmt.Sprintf("programme-%d", i), func(t *testing.T) {
			for _, tc := range []struct {
				name                   string
				onlyP2, excludeP2      bool
				accept, beforeSupplier bool
				prepare                func(*qualR24P3IsolationCall)
				change                 func(*testing.T, qualR24P3CandidateFixture, *qualR24P3IsolationCall)
			}{
				{name: "records-codec-identity", beforeSupplier: true, change: func(t *testing.T, f qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					other := *f.gate.current.codec
					records, err := newRootLeafRecords(&other, c.owner.records.maxAmountBytes)
					require.NoError(t, err)
					require.NotSame(t, f.gate.current.codec, records.codec)
					c.owner.records = records
				}},
				{name: "activation", beforeSupplier: true, change: func(_ *testing.T, _ qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					c.view.activation = "WindDownDeny"
				}},
				{name: "next-supply-nonce", beforeSupplier: true, change: func(t *testing.T, f qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					state := f.state
					accounting := *state.accounting
					accounting.nextSupplyNonce = 1
					state.accounting = &accounting
					var err error
					c.raw, err = c.owner.records.encodeSupplyRecord(&state)
					require.NoError(t, err)
				}},
				{name: "action-nonce", change: func(_ *testing.T, _ qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					c.e.body.actionNonce = 1
				}},
				{name: "token-nonce", change: func(_ *testing.T, _ qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					c.e.body.nonce = 1
				}},
				{name: "token-identity", change: func(t *testing.T, _ qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					c.e.body.token = []byte("OTHER-abcdef")
					require.True(t, vmcommon.ValidateToken(c.e.body.token))
					require.NotEqual(t, c.view.token, c.e.body.token)
					c.e.input.Arguments[0] = bytes.Clone(c.e.body.token)
				}},
				{name: "CEB-identity", change: func(t *testing.T, f qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					c.e.body.cebHash = f.gate.codec.hasher.Compute("synthetic other CEB identity")
					require.Len(t, c.e.body.cebHash, 32)
					require.NotEqual(t, c.view.cebHash, c.e.body.cebHash)
				}},
				{name: "action-origin", excludeP2: true, change: func(t *testing.T, _ qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					c.e.body.origin = bytes.Clone(c.view.supplyOrigin)
					c.e.body.origin[0] ^= 1
					require.NotEqual(t, c.view.supplyOrigin, c.e.body.origin)
					c.e.input.CallerAddr, c.e.input.RecipientAddr = bytes.Clone(c.e.body.origin), bytes.Clone(c.e.body.origin)
				}},
				{name: "not-yet-valid", change: func(_ *testing.T, _ qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					c.e.body.validFrom = 101
				}},
				{name: "expired", change: func(_ *testing.T, _ qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					c.e.body.validUntil = 99
				}},
				{name: "valid-from-inclusive", accept: true, change: func(_ *testing.T, _ qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					c.e.body.validFrom = 100
				}},
				{name: "valid-until-inclusive", accept: true, change: func(_ *testing.T, _ qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					c.e.body.validUntil = 100
				}},
				{name: "three-arguments", change: func(_ *testing.T, _ qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					c.e.input.Arguments = append(c.e.input.Arguments, []byte{1})
				}},
				{name: "amount-encoding-bound", change: func(t *testing.T, _ qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					quantity := c.e.body.quantity.Bytes()
					padded := make([]byte, c.owner.records.maxAmountBytes+1)
					copy(padded[len(padded)-len(quantity):], quantity)
					require.Zero(t, new(big.Int).SetBytes(padded).Cmp(c.e.body.quantity))
					c.e.input.Arguments[1] = padded
				}},
				{name: "view-origin-currentness", excludeP2: true, change: func(t *testing.T, f qualR24P3CandidateFixture, c *qualR24P3IsolationCall) {
					origin := bytes.Clone(f.view.supplyOrigin)
					origin[0] ^= 1
					require.NotEqual(t, f.view.supplyOrigin, origin)
					c.view.supplyOrigin, c.e.body.origin = bytes.Clone(origin), bytes.Clone(origin)
					c.e.input.CallerAddr, c.e.input.RecipientAddr = bytes.Clone(origin), bytes.Clone(origin)
					state := f.state
					state.origin = bytes.Clone(origin)
					var err error
					c.raw, err = c.owner.records.encodeSupplyRecord(&state)
					require.NoError(t, err)
				}},
				{name: "first-P09-locus", onlyP2: true,
					prepare: func(c *qualR24P3IsolationCall) { c.e.facts.supplyReceiptClear = true },
					change:  func(_ *testing.T, _ qualR24P3CandidateFixture, c *qualR24P3IsolationCall) { c.e.facts.firstP09 = false }},
			} {
				if (tc.onlyP2 && i != 2) || (tc.excludeP2 && i == 2) {
					continue
				}
				t.Run(tc.name, func(t *testing.T) {
					f := qualR24P3Candidate(t, i, qualR24P3SelectedPlan(i), qualR24P3SelectedOrigin(t, i))
					defer f.end()
					at, err := governedTimeAt(f.header, f.view.supplyOriginShard)
					require.NoError(t, err)
					require.EqualValues(t, 100, at)
					control := qualR24P3IsolationCall{*f.owner, cloneLifecycleReadView(f.view), bytes.Clone(f.raw), f.e}
					if tc.prepare != nil {
						tc.prepare(&control)
					}
					control.check(t, f, true, true)
					changed := control
					changed.view = cloneLifecycleReadView(control.view)
					changed.e.input = cloneDirectInput(control.e.input)
					tc.change(t, f, &changed)
					changed.check(t, f, tc.accept, !tc.beforeSupplier)
					control.check(t, f, true, true)
				})
			}
		})
	}
}
