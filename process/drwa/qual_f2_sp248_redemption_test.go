package drwa

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

func sp248ControlSubject(w *qualOwnedSupplyWriter, scope []byte) redemptionControlSubject {
	return redemptionControlSubject{w.token, w.origin, w.setup.hash, scope, 1}
}

func sp248Control(s redemptionControlSubject, phase redemptionControlPhase, at HeaderMilliseconds) redemptionControlObservation {
	o := redemptionControlObservation{subject: s.detached(), acceptance: bytes.Repeat([]byte{1}, 32), actionDigest: bytes.Repeat([]byte{3}, 32),
		phase: phase, at: at, lastIssuedValidUntil: at - 1, authorizationMediated: true, accepted: true,
		completeAuthorityInventory: true, exclusiveDurableControl: true, actionFresh: true,
		settled: big.NewInt(10), unfulfilled: big.NewInt(0), fulfilled: big.NewInt(0), pendingOutgoing: big.NewInt(0)}
	if phase != redemptionIdle {
		o.cycle = bytes.Repeat([]byte{2}, 32)
		o.outboundIssuersStopped = true
	}
	return o
}

func sp248Request(o redemptionControlObservation, action redemptionControlAction, quantity int64) redemptionControlRequest {
	r := redemptionControlRequest{action: action, nonce: o.nonce, quantity: big.NewInt(quantity), digest: bytes.Clone(o.actionDigest), cycle: bytes.Clone(o.cycle)}
	if action == redemptionStartDrain {
		r.cycle = bytes.Repeat([]byte{2}, 32)
	}
	return r
}

func TestF2SP248PB02ExactAdmissionAndDrain(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	codec := w.reader.current.current.codec
	s := sp248ControlSubject(w, []byte("fixture-programme"))
	at := HeaderMilliseconds(112)
	idle := sp248Control(s, redemptionIdle, at)
	for _, action := range []redemptionControlAction{redemptionApproveHolderOutbound, redemptionApproveAdminOutbound, redemptionStartDrain} {
		require.NoError(t, checkOpenRedemptionControl(codec, s, at, idle, sp248Request(idle, action, 1), 8))
	}
	for _, action := range []redemptionControlAction{redemptionStartHold, redemptionCollect, redemptionPay, redemptionBurn, redemptionRelease, 0, 255} {
		require.ErrorIs(t, checkOpenRedemptionControl(codec, s, at, idle, sp248Request(idle, action, 1), 8), errSupplyAccounting)
	}
	drain := sp248Control(s, redemptionDraining, at)
	start := sp248Request(drain, redemptionStartHold, 0)
	for _, action := range []redemptionControlAction{redemptionApproveHolderOutbound, redemptionApproveAdminOutbound, redemptionStartDrain, redemptionCollect, redemptionPay, redemptionBurn, redemptionRelease} {
		require.ErrorIs(t, checkOpenRedemptionControl(codec, s, at, drain, sp248Request(drain, action, 1), 8), errSupplyAccounting)
	}
	for name, mutate := range map[string]func(*redemptionControlObservation){
		"stale observation":                 func(o *redemptionControlObservation) { o.at-- },
		"wrong token":                       func(o *redemptionControlObservation) { o.subject.token = []byte("OTHER-abcdef") },
		"wrong origin":                      func(o *redemptionControlObservation) { o.subject.origin = bytes.Repeat([]byte{8}, 32) },
		"wrong CEB":                         func(o *redemptionControlObservation) { o.subject.cebHash = bytes.Repeat([]byte{8}, 32) },
		"wrong epoch":                       func(o *redemptionControlObservation) { o.subject.epoch++ },
		"wrong scope":                       func(o *redemptionControlObservation) { o.subject.scope = []byte("different") },
		"ordinary gated-direct programme":   func(o *redemptionControlObservation) { o.authorizationMediated = false },
		"no acceptance":                     func(o *redemptionControlObservation) { o.accepted = false },
		"no reviewed acceptance commitment": func(o *redemptionControlObservation) { o.acceptance = nil },
		"partial issuer inventory":          func(o *redemptionControlObservation) { o.completeAuthorityInventory = false },
		"unknown durable owner":             func(o *redemptionControlObservation) { o.exclusiveDurableControl = false },
		"issuers not stopped":               func(o *redemptionControlObservation) { o.outboundIssuersStopped = false },
		"no cycle":                          func(o *redemptionControlObservation) { o.cycle = nil },
		"wrong cycle":                       func(o *redemptionControlObservation) { o.cycle = bytes.Repeat([]byte{77}, 32) },
		"wrong action commitment":           func(o *redemptionControlObservation) { o.actionDigest = bytes.Repeat([]byte{5}, 32) },
		"unknown phase":                     func(o *redemptionControlObservation) { o.phase = 0 },
		"still valid outstanding signature": func(o *redemptionControlObservation) { o.lastIssuedValidUntil = at },
		"pending forward":                   func(o *redemptionControlObservation) { o.pendingForward = 1 },
		"pending admin grant":               func(o *redemptionControlObservation) { o.pendingAdmin = 1 },
		"uncertain action identity":         func(o *redemptionControlObservation) { o.actionFresh = false },
		"pending settlement":                func(o *redemptionControlObservation) { o.pendingSettlement = 1 },
		"pending outcome":                   func(o *redemptionControlObservation) { o.pendingOutcome = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			o := drain
			mutate(&o)
			require.ErrorIs(t, checkOpenRedemptionControl(codec, s, at, o, start, 8), errSupplyAccounting)
		})
	}
	require.NoError(t, checkOpenRedemptionControl(codec, s, at, drain, start, 8))
	invalidIdle := idle
	invalidIdle.cycle = drain.cycle
	require.Error(t, checkRedemptionControlSubject(codec, s, at, invalidIdle))
	invalidIdle = idle
	invalidIdle.outboundIssuersStopped = true
	require.Error(t, checkRedemptionControlSubject(codec, s, at, invalidIdle))
	require.Error(t, checkRedemptionControlSubject(nil, s, at, idle))
	wrong := sp248Request(idle, redemptionStartDrain, 0)
	wrong.cycle = nil
	require.Error(t, checkOpenRedemptionControl(codec, s, at, idle, wrong, 8))
	wrong = sp248Request(idle, redemptionApproveHolderOutbound, 0)
	require.Error(t, checkOpenRedemptionControl(codec, s, at, idle, wrong, 8))
	wrong.digest = nil
	require.Error(t, checkOpenRedemptionControl(codec, s, at, idle, wrong, 8))
}

// A test controller serializes the actual *decision* and fixture phase
// transition in its simulated external transaction. Its state is not a new
// native reservation or a claim that a provider implements this contract.
type sp248ControlFixture struct {
	mu      sync.Mutex
	o       redemptionControlObservation
	failure error
	mode    string
}

func (h *sp248ControlFixture) IsInterfaceNil() bool { return h == nil }
func (h *sp248ControlFixture) WithOriginControl(s redemptionControlSubject, r redemptionControlRequest, fn func(redemptionControlObservation) error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failure != nil {
		return h.failure
	}
	switch h.mode {
	case "mutate":
		s.token[0] ^= 1
		r.digest[0] ^= 1
		if r.quantity != nil {
			r.quantity.SetInt64(0)
		}
		return fn(h.o)
	case "omit":
		return nil
	case "ignore":
		_ = fn(h.o)
		return nil
	case "double":
		_ = fn(h.o)
		return fn(h.o)
	default:
		return fn(h.o)
	}
}

func TestF2SP248PB02NoResaleControllerAndRecovery(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	codec := w.reader.current.current.codec
	s := sp248ControlSubject(w, []byte("fixture-programme"))
	at := HeaderMilliseconds(200)
	h := &sp248ControlFixture{o: sp248Control(s, redemptionIdle, at)}
	nApprovals := 0
	approve := func(r redemptionControlRequest) error {
		nApprovals++
		switch r.action {
		case redemptionStartDrain:
			h.o.phase, h.o.cycle, h.o.outboundIssuersStopped = redemptionDraining, bytes.Clone(r.cycle), true
		case redemptionStartHold:
			h.o.phase = redemptionHeld
		case redemptionRelease:
			h.o.phase, h.o.cycle, h.o.outboundIssuersStopped = redemptionIdle, nil, false
		}
		return nil
	}
	run := func(action redemptionControlAction, qty int64) error {
		return withOpenRedemptionApproval(codec, h, s, at, sp248Request(h.o, action, qty), 8, approve)
	}
	// Before a controlled cycle, native holders are not prohibited from
	// ordinary authorized outbound work by this programme decision.
	require.NoError(t, run(redemptionApproveHolderOutbound, 1))
	require.NoError(t, run(redemptionApproveAdminOutbound, 1))
	require.NoError(t, run(redemptionStartDrain, 0))
	require.Equal(t, redemptionDraining, h.o.phase)
	require.Error(t, run(redemptionApproveHolderOutbound, 1))
	require.Error(t, run(redemptionApproveAdminOutbound, 1))
	require.Error(t, run(redemptionCollect, 2))
	h.o.pendingAdmin = 1
	require.Error(t, run(redemptionStartHold, 0))
	h.o.pendingAdmin = 0
	h.o.pendingOutcome = 1
	require.Error(t, run(redemptionStartHold, 0))
	h.o.pendingOutcome = 0
	require.NoError(t, run(redemptionStartHold, 0))

	// Canonical collection and partial method-final payment update the
	// independently reconciled fixture; proof of actual provider finality
	// is not produced by this module.
	require.NoError(t, run(redemptionCollect, 4))
	h.o.settled, h.o.unfulfilled = big.NewInt(14), big.NewInt(4)
	require.Error(t, run(redemptionBurn, 4))
	require.NoError(t, run(redemptionPay, 2))
	h.o.pendingSettlement = 1
	require.Error(t, run(redemptionPay, 2), "ambiguous external payment cannot be retried as another approval")
	require.Error(t, run(redemptionBurn, 2))
	h.o.pendingSettlement = 0
	h.o.unfulfilled, h.o.fulfilled = big.NewInt(2), big.NewInt(2)
	require.Error(t, run(redemptionPay, 3))
	require.Error(t, run(redemptionBurn, 3))
	require.NoError(t, run(redemptionBurn, 2))
	// Accepted/ambiguous burn does NOT release or decrement stock until
	// canonical outcome is actually reconciled. Provider restart keeps cycle.
	h.o.pendingOutcome = 1
	h = &sp248ControlFixture{o: h.o}
	require.Error(t, run(redemptionRelease, 0))
	require.Error(t, run(redemptionApproveHolderOutbound, 1))
	require.Error(t, run(redemptionApproveAdminOutbound, 1))
	h.o.pendingOutcome = 0
	h.o.settled, h.o.fulfilled = big.NewInt(12), big.NewInt(0)
	require.NoError(t, run(redemptionPay, 2))
	h.o.unfulfilled, h.o.fulfilled = big.NewInt(0), big.NewInt(2)
	require.NoError(t, run(redemptionBurn, 2))
	h.o.settled, h.o.fulfilled = big.NewInt(10), big.NewInt(0)
	require.Error(t, run(redemptionRelease, 0), "one nonce zero is not all claims closed")
	h.o.allClaimsBurned = true
	require.Error(t, run(redemptionRelease, 0), "no canonical cycle closure")
	h.o.canonicalCycleClosed = true
	require.Error(t, run(redemptionCollect, 1), "closed cycle cannot collect again")
	require.NoError(t, run(redemptionRelease, 0))
	require.NoError(t, run(redemptionApproveHolderOutbound, 1))
	require.Equal(t, 11, nApprovals)

	// Competing decisions under a held cycle cannot issue either family
	// of outgoing authority. All checks share the controller's transaction.
	h.o = sp248Control(s, redemptionHeld, at)
	before := nApprovals
	var wg sync.WaitGroup
	request := sp248Request(h.o, redemptionApproveHolderOutbound, 1)
	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		r := request
		if i%2 != 0 {
			r.action = redemptionApproveAdminOutbound
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- withOpenRedemptionApproval(codec, h, s, at, r, 8, approve)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.ErrorIs(t, err, errSupplyAccounting)
	}
	require.Equal(t, before, nApprovals)

	// Unknown proof, missing invocation, swallowed error, or duplicate
	// callback do not grant an approval. The owner must roll back on error.
	var nilOwner *sp248ControlFixture
	require.Error(t, withOpenRedemptionApproval(codec, nilOwner, s, at, request, 8, approve))
	require.Error(t, withOpenRedemptionApproval(codec, h, s, at, request, 8, nil))
	h.failure = errors.New("unavailable controller")
	require.ErrorIs(t, withOpenRedemptionApproval(codec, h, s, at, request, 8, approve), h.failure)
	h.failure = nil
	for _, m := range []string{"omit", "ignore", "double"} {
		h.mode = m
		require.ErrorIs(t, withOpenRedemptionApproval(codec, h, s, at, request, 8, approve), errSupplyAccounting)
	}
	h.mode = ""
	require.Equal(t, before, nApprovals)
	// The caller and competent owner receive detached request/subject; a
	// mutation to their copies cannot change the approved exact action.
	h.o = sp248Control(s, redemptionIdle, at)
	r := sp248Request(h.o, redemptionApproveHolderOutbound, 1)
	h.mode = "mutate"
	require.NoError(t, withOpenRedemptionApproval(codec, h, s, at, r, 8, func(approved redemptionControlRequest) error {
		require.Equal(t, big.NewInt(1), approved.quantity)
		require.Equal(t, r.digest, approved.digest)
		approved.quantity.SetInt64(99)
		approved.digest[0] ^= 1
		return nil
	}))
	require.Equal(t, big.NewInt(1), r.quantity)
	require.Equal(t, h.o.actionDigest, r.digest)
	h.mode = ""
	empty := sp248Request(h.o, redemptionStartDrain, 0)
	empty.quantity = nil // phase transition has no quantity
	require.NoError(t, withOpenRedemptionApproval(codec, h, s, at, empty, 8, func(r redemptionControlRequest) error {
		require.Nil(t, r.quantity)
		return nil
	}))
}

func TestF2SP248PB02QuantityAndNativeBurn(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	b := qualF1SupplyBody(t, w, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 0, 0, 3)
	in := w.input(b.function, w.origin, w.origin, w.token, []byte{3})
	p, pr, pa, sa := sp248Prepare(t, w, b, in)
	require.NoError(t, sp248Execute(t, w, b, in, p, pr, pa, sa))
	w.refresh(t)
	sp248Phase(t, w, "Active", "OPEN")
	// Independently valid issuance can increase the origin's inventory
	// while the programme's whole-origin sale controls are held. It cannot
	// consume or release the existing redemption cycle.
	b = qualF1SupplyBody(t, w, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 1, 0, 2)
	in = w.input(b.function, w.origin, w.origin, w.token, []byte{2})
	p, pr, pa, sa = sp248Prepare(t, w, b, in)
	issueAt, err := w.setup.context.Milliseconds()
	require.NoError(t, err)
	issueSubject := sp248ControlSubject(w, p.p.scope)
	held := sp248Control(issueSubject, redemptionHeld, issueAt)
	for _, action := range []redemptionControlAction{redemptionApproveHolderOutbound, redemptionApproveAdminOutbound} {
		require.Error(t, checkOpenRedemptionControl(w.reader.current.current.codec, issueSubject, issueAt, held, sp248Request(held, action, 1), 32))
	}
	require.NoError(t, sp248Execute(t, w, b, in, p, pr, pa, sa))
	w.refresh(t)
	w.positions(t, 2, 5)
	b = qualF1SupplyBody(t, w, supplyOrdinaryDecrease, core.BuiltInFunctionESDTLocalBurn, 2, 0, 2)
	in = w.input(b.function, w.origin, w.origin, w.token, []byte{2})
	p, pr, pa, sa = sp248Prepare(t, w, b, in)
	at, err := w.setup.context.Milliseconds()
	require.NoError(t, err)
	s := sp248ControlSubject(w, p.p.scope)
	o := sp248Control(s, redemptionHeld, at)
	o.actionDigest = bytes.Clone(p.p.digest)
	o.settled, o.unfulfilled, o.fulfilled = big.NewInt(5), big.NewInt(1), big.NewInt(2)
	pr.observation.redemptionUse, pr.observation.redemptionCycle = supplyControlledOpenBurn, bytes.Clone(o.cycle)
	pr.observation.control = o
	codec := w.reader.current.current.codec
	request := sp248Request(o, redemptionBurn, 2)
	require.NoError(t, checkOpenRedemptionControl(codec, s, at, o, request, 32))
	for name, mut := range map[string]func(*redemptionControlObservation){
		"not held":                      func(o *redemptionControlObservation) { o.phase = redemptionDraining },
		"payout unproved":               func(o *redemptionControlObservation) { o.fulfilled = big.NewInt(1) },
		"overcommitted":                 func(o *redemptionControlObservation) { o.unfulfilled = big.NewInt(4) },
		"outbound debit not reconciled": func(o *redemptionControlObservation) { o.pendingOutgoing = big.NewInt(1) },
		"invalid quantity":              func(o *redemptionControlObservation) { o.settled = nil },
		"wrong nonce":                   func(o *redemptionControlObservation) { o.nonce = 1 },
		"closed cycle":                  func(o *redemptionControlObservation) { o.canonicalCycleClosed = true },
		"lost control":                  func(o *redemptionControlObservation) { o.completeAuthorityInventory = false },
	} {
		t.Run(name, func(t *testing.T) {
			pr.observation.control = o
			mut(&pr.observation.control)
			sp248Refused(t, w, b, in, p, pr, pa, sa)
		})
	}
	pr.observation.control = o
	pr.observation.redemptionCycle = bytes.Repeat([]byte{44}, 32)
	sp248Refused(t, w, b, in, p, pr, pa, sa)
	pr.observation.redemptionCycle = bytes.Clone(o.cycle)
	pr.observation.redemptionUse = supplyUnrelatedOpenBurn
	sp248Refused(t, w, b, in, p, pr, pa, sa)
	idle := sp248Control(s, redemptionIdle, at)
	idle.actionDigest = p.p.digest
	pr.observation.control = idle
	pr.observation.redemptionCycle = nil
	v := lifecycleReadView{token: b.token, cebHash: b.cebHash, supplyOrigin: b.origin, cebEpoch: b.epoch, tokenType: b.family, activation: "Active", lifecycle: "OPEN"}
	require.NoError(t, validateSupplyProgramme(codec, b, v, p.p, pr.observation, at, 32))
	pr.observation.control.actionDigest = nil
	require.Error(t, validateSupplyProgramme(codec, b, v, p.p, pr.observation, at, 32))
	pr.observation.control = idle
	pr.observation.redemptionUse = supplyNoOpenRedemption // contradictory active control data
	require.Error(t, validateSupplyProgramme(codec, b, v, p.p, pr.observation, at, 32))
	pr.observation.redemptionUse, pr.observation.control = supplyControlledOpenBurn, o
	pr.observation.redemptionCycle = bytes.Clone(o.cycle)
	require.NoError(t, sp248Execute(t, w, b, in, p, pr, pa, sa))
	w.refresh(t)
	require.Equal(t, uint64(3), w.recordsSupply(t).accounting.liveSupply.Uint64())
	require.Equal(t, uint64(5), w.recordsSupply(t).accounting.cumulativeIssued.Uint64())
	w.positions(t, 3, 3)
	sp248Refused(t, w, b, in, p, pr, pa, sa)
	require.NoError(t, w.owner.Abort())
}

func TestF2SP248PB02OutstandingNativeAuthorities(t *testing.T) {
	// Real existing holder authorization verifier: expired certificate is
	// invalid at the actual evaluated time. Equality in PB02 stays draining.
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	codec := w.reader.current.current.codec
	at, err := w.setup.context.Milliseconds()
	require.NoError(t, err)
	dest := bytes.Repeat([]byte{6}, 32)
	a := transferAuthorization{network: []byte("fixture"), scope: []byte("programme"), token: w.token,
		source: w.origin, destination: dest, quantity: big.NewInt(1), cebEpoch: 1, evidence: []byte("fixture proof")}
	set, keys := qualF1SupplySet(t, "TA")
	verify := func(until HeaderMilliseconds) error {
		raw, e := transferAuthorizationCertificate(codec, a, set, until-1, until)
		require.NoError(t, e)
		digest, e := certificateDigest(codec, raw)
		require.NoError(t, e)
		var signatures [][]byte
		for _, i := range []int{0, 1, 2} {
			signatures = append(signatures, ed25519.Sign(keys[i], digest))
		}
		return verifyTransferAuthorization(codec, w.reader.current.source, a, raw, set, []uint64{0, 1, 2}, signatures,
			certificateLimits{members: 5, bytes: 4096, lifetime: 10})
	}
	require.NoError(t, verify(at))
	require.Error(t, verify(at-1))
	subject := sp248ControlSubject(w, a.scope)
	o := sp248Control(subject, redemptionDraining, at)
	o.lastIssuedValidUntil = at
	require.Error(t, checkOpenRedemptionControl(codec, subject, at, o, sp248Request(o, redemptionStartHold, 0), 32))
	o.lastIssuedValidUntil = at - 1
	require.NoError(t, checkOpenRedemptionControl(codec, subject, at, o, sp248Request(o, redemptionStartHold, 0), 32))

	// Native public direct dispatch refuses the regulated token itself,
	// independent of the external authorization controller.
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(w.args)
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	builtin, err := creator.BuiltInFunctionContainer().Get(core.BuiltInFunctionESDTTransfer)
	require.NoError(t, err)
	root, err := w.db.RootHash()
	require.NoError(t, err)
	journal := w.db.JournalLen()
	input := w.input(core.BuiltInFunctionESDTTransfer, w.origin, dest, w.token, []byte{1})
	classification := NewBuiltInAdmission(&qualSP225Classifier{regulated: map[string]bool{string(w.token): true}})
	require.ErrorIs(t, classification.AdmitBuiltIn(builtin, input), ErrRegulatedTokenOperation)
	after, err := w.db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.db.JournalLen())

	// Existing native source-grant journal shows why even an expired
	// projection is not unused until its exact closure is canonically proven.
	g := qualSourceGrantNew(t)
	g.install(t)
	g.context = qualGovernedContext(t, g.clock, 1, 112)
	g.assertState(t, "OPEN", "", nil)
	state, _, _, err := g.records.load(g.key, g.body)
	require.NoError(t, err)
	require.Equal(t, "OPEN", state)
	o.pendingAdmin = 1
	require.Error(t, checkOpenRedemptionControl(codec, subject, at, o, sp248Request(o, redemptionStartHold, 0), 32))
	require.Error(t, g.consume())
	g.host.faults["unused"] = errors.New("unknown canonical unused state")
	require.Error(t, g.close("EXPIRED"))
	g.assertState(t, "OPEN", "", nil)
	delete(g.host.faults, "unused")
	require.NoError(t, g.close("EXPIRED"))
	g.assertState(t, "CLOSED_UNUSED", "EXPIRED", nil)
	state, _, _, err = g.records.load(g.key, g.body)
	require.NoError(t, err)
	require.Equal(t, "CLOSED_UNUSED", state)
	o.pendingAdmin = 0 // only after fixture canonical proof of exact outcome
	require.NoError(t, checkOpenRedemptionControl(codec, subject, at, o, sp248Request(o, redemptionStartHold, 0), 32))
	require.Error(t, g.consume())
	require.Zero(t, g.host.effectCalls)
}

func TestF2SP248ProgrammeDirectClassificationBoundaries(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	b := qualF1SupplyBody(t, w, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 0, 0, 1)
	in := w.input(b.function, w.origin, w.origin, w.token, []byte{1})
	p, pr, pa, sa := sp248Prepare(t, w, b, in)
	codec := w.reader.current.current.codec
	at, err := w.setup.context.Milliseconds()
	require.NoError(t, err)
	v := lifecycleReadView{token: b.token, cebHash: b.cebHash, supplyOrigin: b.origin, cebEpoch: b.epoch, tokenType: b.family, activation: "Active", lifecycle: "SETUP"}
	require.Error(t, validateSupplyProgramme(nil, b, v, p.p, pr.observation, at, 32))
	bad := b
	bad.function = core.BuiltInFunctionESDTLocalBurn
	require.Error(t, validateSupplyProgramme(codec, bad, v, p.p, pr.observation, at, 32))
	var nilReader *programmeSupplyPolicyReader
	require.True(t, nilReader.IsInterfaceNil())
	_, err = nilReader.ReadSupplyAction(w.setup.context, v, p.p.digest)
	require.Error(t, err)
	r := &programmeSupplyPolicyReader{base: p, programme: pr, body: b, codec: codec, maxAmountBytes: 32}
	require.False(t, r.IsInterfaceNil())
	_, err = r.ReadSupplyAction(nil, v, p.p.digest)
	require.Error(t, err)
	_, err = r.ReadSupplyAction(&HeaderTimeContext{}, v, p.p.digest)
	require.Error(t, err)
	var noNative *supplyNativeOperation
	_, err = noNative.executeProgrammeSupply(nil, w.reader, w.setup.context, in, b, p, pr, pa, sa, nil)
	require.Error(t, err)
	var _ vmcommon.DRWASupplyGate = (*verifiedSupplyEffectGate)(nil)
}

// Model the two serialized approval/stop orders, with a real competing
// goroutine at the fixture control-transaction boundary. A successful
// pre-stop approval must extend the exact issued-certificate horizon; a
// post-stop approval cannot commit. There is no live-chain or provider lock
// assertion from this test owner.
func TestF2SP248PB02IssuanceStopOrders(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	codec := w.reader.current.current.codec
	s := sp248ControlSubject(w, []byte("fixture"))
	for _, saleFirst := range []bool{true, false} {
		at := HeaderMilliseconds(200)
		h := &sp248ControlFixture{o: sp248Control(s, redemptionIdle, at)}
		sale := sp248Request(h.o, redemptionApproveHolderOutbound, 1)
		stop := sp248Request(h.o, redemptionStartDrain, 0)
		entered, release := make(chan struct{}), make(chan struct{})
		saleErr, stopErr := make(chan error, 1), make(chan error, 1)
		runSale := func() {
			saleErr <- withOpenRedemptionApproval(codec, h, s, at, sale, 8, func(_ redemptionControlRequest) error {
				if saleFirst {
					close(entered)
					<-release
				}
				h.o.lastIssuedValidUntil = at + 1
				return nil
			})
		}
		runStop := func() {
			stopErr <- withOpenRedemptionApproval(codec, h, s, at, stop, 8, func(r redemptionControlRequest) error {
				if !saleFirst {
					close(entered)
					<-release
				}
				h.o.phase, h.o.cycle, h.o.outboundIssuersStopped = redemptionDraining, bytes.Clone(r.cycle), true
				return nil
			})
		}
		if saleFirst {
			go runSale()
			<-entered
			go runStop()
		} else {
			go runStop()
			<-entered
			go runSale()
		}
		close(release)
		require.NoError(t, <-stopErr)
		err := <-saleErr
		hold := sp248Request(h.o, redemptionStartHold, 0)
		if saleFirst {
			require.NoError(t, err)
			require.Error(t, checkOpenRedemptionControl(codec, s, at, h.o, hold, 8))
		} else {
			require.Error(t, err)
			require.NoError(t, checkOpenRedemptionControl(codec, s, at, h.o, hold, 8))
		}
	}
}
