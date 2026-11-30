package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// SP2-41 (F07, Lane S): the one admission predicate of new-current-epoch
// holder decisions, against a real account store of an execution shard. The
// shard holds the activation replica of a metachain node on which the real
// registration and activation ran (SP2-38's worlds); its gate carries the one
// CEB decoder; the real block-chain hook is the time source. The inputs that
// other rows own (authority, account, plane, fence, requalification, closure
// plan) are this file's recording stand-ins: they admit or refuse as a case
// sets them and stand for nothing else. Every expected result was written in
// evidence/sp2_41_s_20261130/NOTES.md section 4 before the code.

var errSP241SRefused = errors.New("sp241S input refused")

type sp241SInputs struct {
	refuse map[string]error
	during map[string]func()
	calls  []string
	views  []HolderDecisionView
	bodies [][]byte
	certs  [][]byte
	target [][]byte
}

func (in *sp241SInputs) IsInterfaceNil() bool { return in == nil }

func (in *sp241SInputs) call(name string) error {
	in.calls = append(in.calls, name)
	if f := in.during[name]; f != nil {
		f()
	}
	return in.refuse[name]
}

func (in *sp241SInputs) VerifyHolderDecisionAuthority(view HolderDecisionView, body, certificate []byte) error {
	in.views, in.bodies, in.certs = append(in.views, view), append(in.bodies, body), append(in.certs, certificate)
	return in.call("authority")
}

func (in *sp241SInputs) VerifyHolderDecisionAccount(view HolderDecisionView, body []byte) error {
	in.views, in.bodies = append(in.views, view), append(in.bodies, body)
	return in.call("account")
}

func (in *sp241SInputs) VerifyHolderDecisionPlane([]byte, uint64) error { return in.call("plane") }

func (in *sp241SInputs) VerifyHolderDecisionFence([]byte, uint64) error { return in.call("fence") }

func (in *sp241SInputs) VerifyCurrentizedTarget(token []byte, epoch uint64, hash []byte) error {
	in.target = append(in.target, qualRecordFrame(token, qualA38U64(epoch), hash))
	return in.call("requalification")
}

func (in *sp241SInputs) VerifyClosurePlanNeed(view HolderDecisionView, body []byte) error {
	in.views, in.bodies = append(in.views, view), append(in.bodies, body)
	return in.call("closure")
}

type sp241SWorld struct {
	t      *testing.T
	plan   string
	ceb    *sp238CEB
	n      *sp238SNode
	setup  *SetupShard
	a      *HolderDecisionAdmission
	in     *sp241SInputs
	holder []byte
}

// sp241SHolder is an address of the given shard of the three-shard world.
func sp241SHolder(t *testing.T, shard uint32) []byte {
	t.Helper()
	coord := sp238SCoordinator(t, shard)
	for b := 0; b < 256; b++ {
		address := append(bytes.Repeat([]byte{0x41}, 31), byte(b))
		if coord.ComputeId(address) == shard {
			return address
		}
	}
	require.FailNow(t, "no address of the shard")
	return nil
}

// sp241SNew is shard 1 of the world, its token in Active + lifecycle at the
// genesis CEB (epoch 1), with the predicate and every always-required input.
func sp241SNew(t *testing.T, plan, lifecycle string) *sp241SWorld {
	t.Helper()
	return sp241SNewOn(t, 1, plan, lifecycle)
}

func sp241SNewOn(t *testing.T, shard uint32, plan, lifecycle string) *sp241SWorld {
	t.Helper()
	meta, ceb, _ := sp238SMeta(t, plan, qualContainmentAddress)
	n := sp238SShard(t, shard, ceb, sp238SActivation(meta))
	w := &sp241SWorld{t: t, plan: plan, ceb: ceb, n: n, holder: sp241SHolder(t, shard)}
	w.setup = n.withSetup()
	w.a, w.in = w.admission(true)
	if lifecycle != "SETUP" {
		w.lifecycle(1, lifecycle)
	}
	return w
}

// admission builds the predicate over the shard's store, as a node factory
// would, with the always-required inputs when withInputs.
func (w *sp241SWorld) admission(withInputs bool) (*HolderDecisionAdmission, *sp241SInputs) {
	w.t.Helper()
	a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{Accounts: w.n.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), Coordinator: w.n.coord, RecordBytes: 4096, Dependencies: w.n.gate, Setup: w.setup})
	require.NoError(w.t, err)
	in := &sp241SInputs{refuse: make(map[string]error), during: make(map[string]func())}
	if withInputs {
		require.NoError(w.t, a.SetHeaderTimeSource(w.n.hook))
		require.NoError(w.t, a.SetAuthority(in))
		require.NoError(w.t, a.SetAccount(in))
		require.NoError(w.t, a.SetPlane(in))
		require.NoError(w.t, a.SetFence(in))
	}
	return a, in
}

func (w *sp241SWorld) commit() {
	w.t.Helper()
	_, err := w.n.store.Commit()
	require.NoError(w.t, err)
}

func (w *sp241SWorld) lifecycle(epoch uint64, phase string) {
	w.n.put(sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, epoch, phase))
	w.commit()
}

// activation replaces the state of the shard's Activation record, keeping its
// token, intent and commitment (the stored form, activationRecords.go L184).
func (w *sp241SWorld) activation(state string) {
	w.t.Helper()
	key := append([]byte(registrationActivationPrefix), []byte(sp238SToken)...)
	f, err := w.n.codec.unframe(w.n.value(key), 4)
	require.NoError(w.t, err)
	if state == "RetiredDeny" {
		w.n.put(key, qualRecordFrame(f[0], f[1], []byte(state), []byte("p1"), []byte("p2"), []byte("p3"), []byte("p4")))
	} else {
		w.n.put(key, qualRecordFrame(f[0], f[1], []byte(state), f[3]))
	}
	w.commit()
}

// targetCEB is the requalification target: the same token at epoch 2.
func (w *sp241SWorld) targetCEB() *sp238CEB {
	w.t.Helper()
	coord := sp238SCoordinator(w.t, 1)
	return sp238NewCEB(w.t, sp238SToken, 2, w.plan, func(b *cebBody) {
		b.tokenType = uint32(core.Fungible)
		b.supplyOrigin, b.supplyOriginShard = bytes.Clone(qualContainmentAddress), coord.ComputeId(qualContainmentAddress)
	})
}

// prepare stores the target's body and every dependency, without making it
// current: the prepared-only state.
func (w *sp241SWorld) prepare(target *sp238CEB) {
	w.t.Helper()
	for i, r := range target.references {
		require.NoError(w.t, w.n.gate.installDependency(r, target.materials[i]))
	}
	hash, err := w.n.gate.installBody(target.body.token, target.body.epoch, target.raw)
	require.NoError(w.t, err)
	require.Equal(w.t, target.hash, hash)
	w.commit()
}

// currentize moves this shard's pointer to the target (Part A 4.9 rule 8).
func (w *sp241SWorld) currentize(target *sp238CEB) {
	w.t.Helper()
	require.NoError(w.t, w.n.gate.installCurrent(target.body.token, target.body.epoch, target.hash))
	w.commit()
}

func (w *sp241SWorld) request(epoch uint64) HolderDecisionRequest {
	return HolderDecisionRequest{Class: HolderEligibilityDecision, Token: []byte(sp238SToken), Holder: bytes.Clone(w.holder),
		CEBEpoch: epoch, Version: 1, Body: []byte("synthetic decision body"), Certificate: []byte("synthetic certificate set")}
}

// admit runs the predicate and requires that it wrote nothing, admitted or not.
func (w *sp241SWorld) admit(r HolderDecisionRequest) (HolderDecisionView, error) {
	w.t.Helper()
	root, journal := w.n.root(), w.n.store.JournalLen()
	view, err := w.a.Admit(r)
	require.Equal(w.t, root, w.n.root(), "the predicate writes nothing")
	require.Equal(w.t, journal, w.n.store.JournalLen(), "the predicate leaves no journal entry")
	return view, err
}

// final plants a final head of the request's record key, as the canonical
// promotion of SP2-22's records leaves it, and returns its commitment.
func (w *sp241SWorld) final(r HolderDecisionRequest, version uint64) []byte {
	w.t.Helper()
	key, err := HolderDecisionKey(r.Class, r.Token, r.Holder)
	require.NoError(w.t, err)
	encoded, err := w.a.heads.encode(pendingFinalCandidate{key: key, version: version, body: []byte("an earlier decision"), origin: []byte("origin-block")})
	require.NoError(w.t, err)
	finalKey, err := w.a.heads.key("final", key)
	require.NoError(w.t, err)
	w.n.put(finalKey, encoded)
	w.commit()
	return blake2b.NewBlake2b().Compute(string(encoded))
}

// Q7.2, R1.1 on an unchanged CEB: SETUP_SEALED and OPEN admit a decision of
// the exact current epoch when every input admits. The view carries the CEB
// hash and dependency hash of the shard's own gate and the predicate's own
// key; every input sees the same view; nothing is written.
func TestQualSP241SAdmitsOnTheExactCurrentCEB(t *testing.T) {
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		for _, phase := range []string{"SETUP_SEALED", "OPEN"} {
			t.Run(plan+"/"+phase, func(t *testing.T) {
				w := sp241SNew(t, plan, phase)
				for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
					r := w.request(1)
					r.Class = class
					view, err := w.admit(r)
					require.NoError(t, err)
					key, err := HolderDecisionKey(class, r.Token, r.Holder)
					require.NoError(t, err)
					require.Equal(t, HolderDecisionView{Class: class, Token: r.Token, Holder: r.Holder, Key: key, CEBEpoch: 1,
						CEBHash: w.ceb.hash, DependencyHash: w.ceb.commitment(t), Activation: "Active", Lifecycle: phase, Version: 1}, view)
				}
				require.Equal(t, []string{"plane", "fence", "authority", "account", "plane", "fence", "authority", "account"}, w.in.calls)
				require.Equal(t, [][]byte{[]byte("synthetic certificate set"), []byte("synthetic certificate set")}, w.in.certs)
				for _, body := range w.in.bodies {
					require.Equal(t, []byte("synthetic decision body"), body)
				}
			})
		}
	}
}

// Q7.1/Q7.2: in SETUP a decision is refused until this shard's own setup
// readiness exists, and admitted after the real readiness call wrote it.
func TestQualSP241SSetupNeedsLocalReadiness(t *testing.T) {
	w := sp241SNew(t, "burn-and-retire", "SETUP")
	_, err := w.admit(w.request(1))
	require.ErrorIs(t, err, ErrSetupShard)
	require.Empty(t, w.in.calls, "refused at the lifecycle matrix, before any input")

	output, err := w.setup.Function().ProcessBuiltinFunction(nil, nil, sp238SCall(1, sp238SToken, 1, "SETUP_READY_ACK", sp238SReady(t, w.ceb)))
	require.NoError(t, err)
	require.NotNil(t, output)
	w.commit()
	view, err := w.admit(w.request(1))
	require.NoError(t, err)
	require.Equal(t, "SETUP", view.Lifecycle)
}

// R1.1, R2.1-R2.3: in REQUALIFYING a decision is admitted only on the
// currentized target, and only through the requalification input.
func TestQualSP241SRequalifyingAdmitsOnlyOnTheCurrentizedTarget(t *testing.T) {
	w := sp241SNew(t, "burn-and-retire", "REQUALIFYING")
	target := w.targetCEB()

	// Closed at the source epoch, no requalification input: refused.
	_, err := w.admit(w.request(1))
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.NoError(t, w.a.SetRequalification(w.in))
	require.ErrorIs(t, w.a.SetRequalification(w.in), ErrHolderDecisionAdmission, "installed once")

	// The input says the shard has not currentized the target: refused.
	w.in.refuse["requalification"] = errSP241SRefused
	_, err = w.admit(w.request(1))
	require.ErrorIs(t, err, errSP241SRefused)

	// Prepared only: the target body and dependencies are stored, the pointer
	// is still the source. A target-epoch decision is refused whatever the
	// input says; a received body is not canonical application.
	w.prepare(target)
	delete(w.in.refuse, "requalification")
	_, err = w.admit(w.request(2))
	require.Error(t, err)

	// Currentized: pointer and lifecycle record at the target epoch. Admitted,
	// and the input was asked about exactly the target's epoch and hash.
	w.currentize(target)
	w.lifecycle(2, "REQUALIFYING")
	w.in.target = nil
	view, err := w.admit(w.request(2))
	require.NoError(t, err)
	require.Equal(t, target.hash, view.CEBHash)
	require.Equal(t, target.commitment(t), view.DependencyHash)
	require.Equal(t, [][]byte{qualRecordFrame([]byte(sp238SToken), qualA38U64(2), target.hash)}, w.in.target)

	// Obsolete: a source-epoch decision after currentization is refused.
	_, err = w.admit(w.request(1))
	require.Error(t, err)

	// The pointer is at the target but the lifecycle record still names the
	// source epoch: the reader refuses (the representation is SP2-52's; until
	// it is fixed this state is closed).
	w.lifecycle(1, "REQUALIFYING")
	_, err = w.admit(w.request(2))
	require.Error(t, err)
}

// Q7.3, Q7.4 and the reader's own closed states: the matrix of Part A 7.5.
func TestQualSP241SLifecycleMatrix(t *testing.T) {
	t.Run("WIND_DOWN needs the closure-plan input", func(t *testing.T) {
		w := sp241SNew(t, "burn-and-retire", "WIND_DOWN")
		w.activation("WindDownDeny")
		_, err := w.admit(w.request(1))
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		require.NoError(t, w.a.SetClosureNeed(w.in))
		w.in.refuse["closure"] = errSP241SRefused
		_, err = w.admit(w.request(1))
		require.ErrorIs(t, err, errSP241SRefused)
		delete(w.in.refuse, "closure")
		view, err := w.admit(w.request(1))
		require.NoError(t, err)
		require.Equal(t, "WindDownDeny", view.Activation)
		require.Equal(t, "WIND_DOWN", view.Lifecycle)
	})
	for _, c := range []struct{ activation, lifecycle string }{
		{"WindDownDeny", "WIND_DOWN_SEALED"}, {"Active", "RETIRED"}, {"Active", "WIND_DOWN"},
		{"WindDownDeny", "OPEN"}, {"BootstrapDeny", "OPEN"}, {"RetiredDeny", "RETIRED"},
	} {
		t.Run(c.activation+"/"+c.lifecycle, func(t *testing.T) {
			w := sp241SNew(t, "burn-and-retire", c.lifecycle)
			require.NoError(t, w.a.SetClosureNeed(w.in))
			require.NoError(t, w.a.SetRequalification(w.in))
			if c.activation != "Active" {
				w.activation(c.activation)
			}
			_, err := w.admit(w.request(1))
			require.Error(t, err)
			require.Empty(t, w.in.calls, "refused before any input")
		})
	}
}

// Q2, the always-required inputs: without each the predicate refuses; each
// refusal stops the predicate at that input; each input is installed once.
func TestQualSP241SEveryInputIsRequired(t *testing.T) {
	w := sp241SNew(t, "burn-and-retire", "OPEN")
	for missing := 0; missing < 5; missing++ {
		a, in := w.admission(false)
		steps := []func() error{
			func() error { return a.SetHeaderTimeSource(w.n.hook) },
			func() error { return a.SetAuthority(in) },
			func() error { return a.SetAccount(in) },
			func() error { return a.SetPlane(in) },
			func() error { return a.SetFence(in) },
		}
		for i, step := range steps {
			if i != missing {
				require.NoError(t, step())
				require.ErrorIs(t, step(), ErrHolderDecisionAdmission, "installed once")
			}
		}
		_, err := a.Admit(w.request(1))
		require.ErrorIs(t, err, ErrHolderDecisionAdmission, "missing input %d", missing)
		require.Empty(t, in.calls)
	}
	a, _ := w.admission(false)
	require.ErrorIs(t, a.SetAuthority(nil), ErrHolderDecisionAdmission)
	require.ErrorIs(t, a.SetHeaderTimeSource(nil), ErrHolderDecisionAdmission)
	other := sp241SNew(t, "burn-and-retire", "OPEN")
	require.ErrorIs(t, a.SetHeaderTimeSource(other.n.hook), ErrHolderDecisionAdmission, "a time source of another store")

	order := []string{"plane", "fence", "authority", "account"}
	for i, name := range order {
		w.in.calls, w.in.refuse = nil, map[string]error{name: errSP241SRefused}
		_, err := w.admit(w.request(1))
		require.ErrorIs(t, err, errSP241SRefused, name)
		require.Equal(t, order[:i+1], w.in.calls, name)
	}
}

// Q2, the bindings: class, token, holder, shard, epoch, dependencies.
func TestQualSP241SBindings(t *testing.T) {
	w := sp241SNew(t, "burn-and-retire", "OPEN")
	cases := map[string]func(r *HolderDecisionRequest){
		"unknown class":                func(r *HolderDecisionRequest) { r.Class = "TransferAuthorization" },
		"empty class":                  func(r *HolderDecisionRequest) { r.Class = "" },
		"token that is no member here": func(r *HolderDecisionRequest) { r.Token = []byte("OTHER-abcdef") },
		"malformed token":              func(r *HolderDecisionRequest) { r.Token = []byte("token") },
		"holder of another shard":      func(r *HolderDecisionRequest) { r.Holder = sp241SHolder(t, 0) },
		"holder of another length":     func(r *HolderDecisionRequest) { r.Holder = r.Holder[:31] },
		"epoch zero":                   func(r *HolderDecisionRequest) { r.CEBEpoch = 0 },
		"epoch not current":            func(r *HolderDecisionRequest) { r.CEBEpoch = 2 },
		"predecessor of another width": func(r *HolderDecisionRequest) { r.Predecessor = []byte{1} },
	}
	for name, change := range cases {
		r := w.request(1)
		change(&r)
		_, err := w.admit(r)
		require.Error(t, err, name)
	}
	require.Empty(t, w.in.calls)

	// A predecessor where the key has no head: refused at the head, after the
	// plane and fence and before authority and account.
	r := w.request(1)
	r.Predecessor = bytes.Repeat([]byte{1}, 32)
	_, err := w.admit(r)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Equal(t, []string{"plane", "fence"}, w.in.calls)

	// A dependency of the current CEB missing on this shard.
	meta, ceb, _ := sp238SMeta(t, "burn-and-retire", qualContainmentAddress)
	n := &sp238SNode{t: t, shard: 1, store: qualRegistrationStore(t, 0)}
	n.gate = sp238Gate(t, n.store)
	qualRecordPut(t, n.store, shardMemberKey(ceb.body.token), []byte{1})
	qualRecordPut(t, n.store, append([]byte(registrationActivationPrefix), ceb.body.token...), sp238SActivation(meta))
	qualRecordPut(t, n.store, sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "OPEN"))
	ceb.install(t, n.gate, 0)
	_, err = n.store.Commit()
	require.NoError(t, err)
	n.boundary, err = NewRollbackContainment(n.store)
	require.NoError(t, err)
	n.coord = sp238SCoordinator(t, 1)
	n.hook, _ = qualT42Hook(t, n.store, 1, true)
	n.context, _ = qualT42Install(t, n.hook, 1, 1)
	n.build()
	partial := &sp241SWorld{t: t, plan: "burn-and-retire", ceb: ceb, n: n, holder: w.holder}
	partial.setup = n.withSetup()
	partial.a, partial.in = partial.admission(true)
	_, err = partial.admit(partial.request(1))
	require.Error(t, err)
	require.Empty(t, partial.in.calls)

	// The metachain is not a holder shard: no predicate is built there.
	_, err = NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{Accounts: meta.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), Coordinator: sp238SCoordinator(t, core.MetachainShardId), RecordBytes: 4096,
		Dependencies: meta.gate, Setup: partial.setup})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
}

// R7.1, Q3.2: the request binds the record key's current final head, exactly.
func TestQualSP241SPredecessorIsTheCurrentFinalHead(t *testing.T) {
	w := sp241SNew(t, "burn-and-retire", "OPEN")
	r := w.request(1)
	_, err := w.admit(r)
	require.NoError(t, err, "no head: no predecessor")

	head := w.final(r, 1)
	_, err = w.admit(r)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission, "a head exists: an empty predecessor is a replay of the first write")
	r.Predecessor = bytes.Repeat([]byte{9}, 32)
	_, err = w.admit(r)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission, "another predecessor")
	r.Predecessor = head
	view, err := w.admit(r)
	require.NoError(t, err)
	require.Equal(t, head, view.Predecessor)

	// The heads are per class: the other class of the same holder has none.
	other := w.request(1)
	other.Class = HolderFinancialCrimeDecision
	_, err = w.admit(other)
	require.NoError(t, err)
}

// Q3.1, R7.1: a state the predicate read that changes during the call
// refuses, and the change itself is reverted with the refusal.
func TestQualSP241SChangeDuringTheCallRefuses(t *testing.T) {
	changes := map[string]func(w *sp241SWorld){
		"lifecycle record": func(w *sp241SWorld) {
			w.n.put(sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"))
		},
		"activation record": func(w *sp241SWorld) {
			key := append([]byte(registrationActivationPrefix), []byte(sp238SToken)...)
			f, err := w.n.codec.unframe(w.n.value(key), 4)
			require.NoError(w.t, err)
			w.n.put(key, qualRecordFrame(f[0], f[1], []byte("WindDownDeny"), f[3]))
		},
		"current pointer": func(w *sp241SWorld) {
			target := w.targetCEB()
			for i, r := range target.references {
				require.NoError(w.t, w.n.gate.installDependency(r, target.materials[i]))
			}
			_, err := w.n.gate.installBody(target.body.token, target.body.epoch, target.raw)
			require.NoError(w.t, err)
			require.NoError(w.t, w.n.gate.installCurrent(target.body.token, target.body.epoch, target.hash))
		},
		"membership": func(w *sp241SWorld) { w.n.put(shardMemberKey([]byte(sp238SToken)), []byte{0}) },
		"final head": func(w *sp241SWorld) {
			key, err := HolderDecisionKey(HolderEligibilityDecision, []byte(sp238SToken), w.holder)
			require.NoError(w.t, err)
			encoded, err := w.a.heads.encode(pendingFinalCandidate{key: key, version: 1, body: []byte("x"), origin: []byte("o")})
			require.NoError(w.t, err)
			finalKey, err := w.a.heads.key("final", key)
			require.NoError(w.t, err)
			w.n.put(finalKey, encoded)
		},
	}
	for name, change := range changes {
		for _, during := range []string{"authority", "account"} {
			t.Run(name+"/during "+during, func(t *testing.T) {
				w := sp241SNew(t, "burn-and-retire", "OPEN")
				w.in.during[during] = func() { change(w) }
				_, err := w.admit(w.request(1))
				require.Error(t, err)
				delete(w.in.during, during)
				_, err = w.admit(w.request(1))
				require.NoError(t, err, "the change was reverted with the refusal")
			})
		}
	}
}

// R3.1, item 5: the predicate reads its own shard only. Shard 1 has applied
// the target and admits; shard 0 still holds the source as current and
// refuses a target decision of its own holder. Nothing of shard 0 is given to
// shard 1's predicate, and nothing of the metachain.
func TestQualSP241SAnotherShardsLagDoesNotBlock(t *testing.T) {
	ready := sp241SNewOn(t, 1, "burn-and-retire", "REQUALIFYING")
	lagging := sp241SNewOn(t, 0, "burn-and-retire", "REQUALIFYING")
	for _, w := range []*sp241SWorld{ready, lagging} {
		require.NoError(t, w.a.SetRequalification(w.in))
	}
	target := ready.targetCEB()
	ready.prepare(target)
	ready.currentize(target)
	ready.lifecycle(2, "REQUALIFYING")
	lagging.prepare(lagging.targetCEB())

	_, err := ready.admit(ready.request(2))
	require.NoError(t, err)
	_, err = lagging.admit(lagging.request(2))
	require.Error(t, err)
	require.NotSame(t, ready.n.store, lagging.n.store)
}

// Q5: every owner rebuilt over the same committed store gives the same
// outcomes: an admitted request is admitted again, a refused one refused.
func TestQualSP241SRebuiltOwnersGiveTheSameOutcomes(t *testing.T) {
	w := sp241SNew(t, "burn-and-retire", "OPEN")
	r := w.request(1)
	head := w.final(r, 1)
	stale := r
	r.Predecessor = head
	_, err := w.admit(r)
	require.NoError(t, err)
	_, err = w.admit(stale)
	require.Error(t, err)

	w.n.gate = sp238Gate(t, w.n.store)
	w.n.build()
	w.setup = w.n.withSetup()
	w.a, w.in = w.admission(true)
	_, err = w.admit(r)
	require.NoError(t, err)
	_, err = w.admit(stale)
	require.Error(t, err)
}

// Construction, the read-only head reader, and the refusals that come before
// the current CEB is read.
func TestQualSP241SConstructionAndReadOnlyHeads(t *testing.T) {
	w := sp241SNew(t, "burn-and-retire", "OPEN")
	other := qualRegistrationStore(t, 0)
	good := func() ArgsHolderDecisionAdmission {
		return ArgsHolderDecisionAdmission{Accounts: w.n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
			Coordinator: w.n.coord, RecordBytes: 4096, Dependencies: w.n.gate, Setup: w.setup}
	}
	for name, change := range map[string]func(*ArgsHolderDecisionAdmission){
		"no accounts":            func(a *ArgsHolderDecisionAdmission) { a.Accounts = nil },
		"no coordinator":         func(a *ArgsHolderDecisionAdmission) { a.Coordinator = nil },
		"no gate":                func(a *ArgsHolderDecisionAdmission) { a.Dependencies = nil },
		"gate of another store":  func(a *ArgsHolderDecisionAdmission) { a.Dependencies = sp238Gate(t, other) },
		"no setup owner":         func(a *ArgsHolderDecisionAdmission) { a.Setup = nil },
		"no record byte limit":   func(a *ArgsHolderDecisionAdmission) { a.RecordBytes = 0 },
		"no hasher":              func(a *ArgsHolderDecisionAdmission) { a.Hasher = nil },
		"a gate without a codec": func(a *ArgsHolderDecisionAdmission) { a.Dependencies = &LocalDependencyGate{} },
	} {
		args := good()
		change(&args)
		a, err := NewHolderDecisionAdmission(args)
		require.Error(t, err, name)
		require.True(t, a.IsInterfaceNil(), name)
	}
	var none *HolderDecisionAdmission
	require.True(t, none.IsInterfaceNil())
	_, err := none.Admit(w.request(1))
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.ErrorIs(t, none.SetPlane(w.in), ErrHolderDecisionAdmission)
	require.False(t, w.a.IsInterfaceNil())

	require.NoError(t, w.a.SetClosureNeed(w.in))
	require.ErrorIs(t, w.a.SetClosureNeed(w.in), ErrHolderDecisionAdmission, "installed once")

	// The head reader stages nothing: every write callback refuses, and a
	// staging through it is refused with nothing written.
	host := &holderDecisionHeadHost{}
	require.False(t, host.IsInterfaceNil())
	require.ErrorIs(t, host.Admit(nil), ErrHolderDecisionAdmission)
	_, err = host.Initialize(nil)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.ErrorIs(t, host.Canonical(nil, nil), ErrHolderDecisionAdmission)
	_, err = host.Observe(nil)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	key, err := HolderDecisionKey(HolderEligibilityDecision, []byte(sp238SToken), w.holder)
	require.NoError(t, err)
	root := w.n.root()
	require.Error(t, w.a.heads.stage(pendingFinalCandidate{key: key, version: 1, body: []byte("b"), origin: []byte("o")}))
	require.Equal(t, root, w.n.root())

	// A time source with no evaluated header: refused before any read.
	a, in := w.admission(false)
	hook, _ := qualT42Hook(t, w.n.store, 1, true)
	require.NoError(t, a.SetHeaderTimeSource(hook))
	for _, set := range []error{a.SetAuthority(in), a.SetAccount(in), a.SetPlane(in), a.SetFence(in)} {
		require.NoError(t, set)
	}
	_, err = a.Admit(w.request(1))
	require.Error(t, err)
	require.Empty(t, in.calls)
}

// The G15 carry: an unreadable final head is not "no head". A malformed
// record under the key refuses, whatever predecessor the request names.
func TestQualSP241SUnreadableHeadRefuses(t *testing.T) {
	w := sp241SNew(t, "burn-and-retire", "OPEN")
	r := w.request(1)
	key, err := HolderDecisionKey(r.Class, r.Token, r.Holder)
	require.NoError(t, err)
	finalKey, err := w.a.heads.key("final", key)
	require.NoError(t, err)
	w.n.put(finalKey, []byte("not a framed record"))
	w.commit()
	for _, predecessor := range [][]byte{nil, bytes.Repeat([]byte{3}, 32)} {
		r.Predecessor = predecessor
		_, err = w.admit(r)
		require.Error(t, err)
		require.Equal(t, []string{"plane", "fence"}, w.in.calls[len(w.in.calls)-2:])
		require.NotContains(t, w.in.calls, "authority")
	}
}
