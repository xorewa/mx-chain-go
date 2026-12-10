package drwa

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-26 (P11, Part A L6317-6322, INV-15) on the one all-shard family a
// production path constructs today, the setup seal: the real metachain owners
// (convergence host, seal origin, carrier funding, setup lifecycle), three
// shards with the real seal call and registry, canonical evidence of each
// shard's acknowledgement, and on every node the local dependency gate.
// Synthetic: the CEB decoder, the CEB's dependency list and their materials.

// sp226Seal brings the metachain to SETUP_SEALED with the seal phase created
// and replicated, and returns the seal transition, its binding and the calls.
func sp226Seal(t *testing.T, w *sp237World) (convergenceTransition, []byte, []vmcommon.OutputTransfer) {
	t.Helper()
	ready, sealed := w.ready(), w.sealed()
	require.NoError(t, w.life.phases.create(ready))
	for _, s := range w.shards {
		w.produce(ready, s)
		require.NoError(t, w.acknowledge(ready, s))
	}
	require.NoError(t, w.life.phases.complete(ready))
	require.NoError(t, w.advance("SETUP_SEALED", ready))
	require.NoError(t, w.life.phases.create(sealed))
	binding := w.binding(sealed)
	return sealed, binding, w.replicate("SETUP_SEALED", binding)
}

// Shard-local consumer. The seal arrives on a shard under a binding that
// carries the dependency hash of the token's current CEB. The shard seals and
// acknowledges only when that CEB's body and every dependency it names are in
// the shard's own state with their exact hashes and commit to that hash.
// Absent, other bytes, another CEB, an incomplete list, not canonical: the
// call is refused, the shard stays in SETUP, no acknowledgement exists.
func TestQualSP226ShardSealsOnlyWithItsLocalDependencies(t *testing.T) {
	w := sp237New(t)
	_, binding, legs := sp226Seal(t, w)
	s := w.shards[0]
	decoder := sp226DecoderOf(w.seals[0].Dependencies())
	references := sp226LifecycleReferences()
	materials := sp226LifecycleMaterials()
	ackKey, ackValue := sp237AckItem(s, binding)
	pointerKey := sp237Pointer(sp237Token)
	pointer := s.value(core.SystemAccountAddress, pointerKey)
	put := func(key, value []byte) func() {
		return func() { qualRecordPut(t, s.store, key, value); s.commit() }
	}
	notCanonical := errors.New("not the canonically applied bytes")
	defects := []struct {
		name      string
		set, undo func()
	}{}
	add := func(name string, set, undo func()) {
		defects = append(defects, struct {
			name      string
			set, undo func()
		}{name, set, undo})
	}
	for _, r := range references {
		key, material := sp226MaterialKey(r), materials[string(r.Kind)]
		add("the "+string(r.Kind)+" dependency is absent", put(key, nil), put(key, material))
		add("the "+string(r.Kind)+" dependency is other bytes", put(key, append([]byte("x"), material...)), put(key, material))
	}
	bodyKey := sp226BodyKey(sp237Token, 1)
	add("the CEB body is absent", put(bodyKey, nil), put(bodyKey, w.f.x.genesis))
	add("the CEB body is other bytes", put(bodyKey, []byte("another body")), put(bodyKey, w.f.x.genesis))
	add("the current CEB is another one", put(pointerKey, qualRecordFrame(binary.BigEndian.AppendUint64(nil, 1), sp226Hash([]byte("another CEB")))), put(pointerKey, pointer))
	add("the current CEB is of a later epoch", put(pointerKey, qualRecordFrame(binary.BigEndian.AppendUint64(nil, 2), w.f.hash)), put(pointerKey, pointer))
	add("no current CEB", put(pointerKey, nil), put(pointerKey, pointer))
	add("the decoder names fewer dependencies than the hash commits", func() { decoder.subset = true }, func() { decoder.subset = false })
	add("the CEB is not the canonically applied one", func() { decoder.currentErr = notCanonical }, func() { decoder.currentErr = nil })
	add("a dependency is not the canonically applied one", func() { decoder.dependencyErr = notCanonical }, func() { decoder.dependencyErr = nil })
	add("the body cannot be decoded", func() { decoder.dependenciesErr = notCanonical }, func() { decoder.dependenciesErr = nil })

	for _, defect := range defects {
		defect.set()
		before := s.root()
		output, err := w.deliver(s, legs[0])
		require.Error(t, err, defect.name)
		require.Nil(t, output, defect.name)
		require.Equal(t, before, s.root(), defect.name)
		require.Equal(t, sp237Record(sp237Token, 1, "SETUP"), s.sp237Held(sp237Token), defect.name)
		require.Empty(t, s.value(core.SystemAccountAddress, ackKey), defect.name)
		require.NoError(t, w.setupLeg(0), "%s: the shard keeps its setup power, it has not sealed", defect.name)
		defect.undo()
	}

	// The same seal under a binding that commits another dependency hash.
	other := w.sealed()
	other.dependencies = sp226Hash([]byte("another dependency set"))
	before := s.root()
	_, err := s.call(sp237Seal(0, sp237Token, 1, "SETUP_SEALED", w.binding(other)))
	require.ErrorIs(t, err, errCurrentLocalDependency)
	require.Equal(t, before, s.root())

	// Everything local and exact: the same first call seals and acknowledges.
	_, err = w.deliver(s, legs[0])
	require.NoError(t, err)
	require.Equal(t, sp237Record(sp237Token, 1, "SETUP_SEALED"), s.sp237Held(sp237Token))
	require.Equal(t, ackValue, s.value(core.SystemAccountAddress, ackKey))
	require.Positive(t, decoder.currents)
}

// Metachain-local consumer. A setup phase is created only with the dependency
// hash of the current CEB as the metachain itself holds it. With a dependency
// missing or different in the metachain's own state, or under a binding that
// commits another hash, no phase is created and nothing is written.
func TestQualSP226MetachainAdmitsAPhaseOnlyWithItsLocalDependencies(t *testing.T) {
	w := sp237New(t)
	store := w.f.x.f.store
	ready := w.ready()
	decoder := sp226DecoderOf(w.origin.Dependencies())
	r := sp226LifecycleReferences()[0]
	key, material := sp226MaterialKey(r), sp226LifecycleMaterials()[string(r.Kind)]
	refused := func(label string, tr convergenceTransition) {
		t.Helper()
		w.denied(label+": the family owner", func() error { return w.host.VerifyTransition(w.binding(tr)) })
		w.denied(label+": creation", func() error { return w.life.phases.create(tr) })
	}
	qualRecordPut(t, store, key, []byte("another authority bundle"))
	refused("a dependency of other bytes on the metachain", ready)
	qualRecordPut(t, store, key, material)

	other := w.ready()
	other.dependencies = sp226Hash([]byte("another dependency set"))
	refused("a binding that commits another dependency hash", other)
	decoder.subset = true
	refused("a decoder naming fewer dependencies", ready)
	decoder.subset = false
	decoder.currentErr = errors.New("not canonical")
	refused("a CEB that is not the canonically applied one", ready)
	decoder.currentErr = nil

	// An owner whose gate has no decoder, as the node is built today.
	bare, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: store, Marshaller: w.host.args.Records.marshaller,
		Hasher: w.host.args.Records.hasher, RecordBytes: 4096})
	require.NoError(t, err)
	undecoded, err := NewLifecycleSealOrigin(ArgsLifecycleSealOrigin{Accounts: store, Marshaller: w.host.args.Records.marshaller,
		Hasher: w.host.args.Records.hasher, Funding: w.funding, Shards: 3, RecordBytes: 4096, Dependencies: bare})
	require.NoError(t, err)
	good, err := decodeConvergenceBinding(w.host.args.Records, w.binding(ready))
	require.NoError(t, err)
	require.ErrorIs(t, undecoded.VerifyTransition(*good), errCurrentLocalDependency)
	require.NoError(t, w.origin.VerifyTransition(*good))

	require.NoError(t, w.life.phases.create(ready), "with the metachain's own dependencies complete, the phase is created")
}

// Cross-shard. One shard lacks a dependency of the CEB. Its seal is refused,
// so its acknowledgement does not exist and its bit stays clear: the phase
// cannot complete, however often it is asked and whatever else arrives. A
// duplicate acknowledgement changes nothing; another shard's evidence under
// this shard's name, and an acknowledgement of a phase that commits another
// dependency hash, are refused. When the dependency has arrived, the same
// call is driven again for that shard alone, after its owners and the
// metachain's were rebuilt from their stores: the shard seals once, its bit
// is set once, the phase completes once. The first call arriving late, and
// the redriven one arriving again, change nothing.
func TestQualSP226MissingDependencyKeepsTheBitClearUntilRedriven(t *testing.T) {
	w := sp237New(t)
	lagging := w.shards[2]
	r := sp226LifecycleReferences()[0]
	key, material := sp226MaterialKey(r), sp226LifecycleMaterials()[string(r.Kind)]
	qualRecordPut(t, lagging.store, key, nil)
	lagging.commit()

	// Replication is funded before anything is emitted: with too little for
	// the complete shard set nothing is emitted and no shard can seal.
	ready, sealed := w.ready(), w.sealed()
	require.NoError(t, w.life.phases.create(ready))
	for _, s := range w.shards {
		w.produce(ready, s)
		require.NoError(t, w.acknowledge(ready, s))
	}
	require.NoError(t, w.life.phases.complete(ready))
	require.NoError(t, w.advance("SETUP_SEALED", ready))
	require.NoError(t, w.life.phases.create(sealed))
	binding := w.binding(sealed)
	w.denied("replication funded for two shards of three", func() error {
		output := &vmcommon.VMOutput{}
		_, e := w.origin.Replicate(output, []byte(sp237Token), 1, "SETUP_SEALED", binding, 100+2*sp237LegGas)
		require.Empty(t, output.OutputAccounts)
		return e
	})
	w.denied("the seal phase without any acknowledgement", func() error { return w.life.phases.complete(sealed) })
	legs := w.replicate("SETUP_SEALED", binding)

	// submit presents one shard's acknowledgement with its canonical evidence
	// and returns a repeat of exactly that submission.
	var firstExecution, firstEvidence []byte
	submit := func(s *sp232Shard) func() error {
		ackKey, _ := sp237AckItem(s, binding)
		s.settle()
		hash, header := s.f.bHash, s.f.w.Consumer
		execution, evidence := s.f.hash(s.f.w.Account.ExecutedHeader), sp223Evidence(t, s.witness(ackKey))
		if s.id == 0 {
			firstExecution, firstEvidence = execution, evidence
		}
		again := func() error {
			w.block.hash, w.block.header = hash, header
			return w.life.phases.acknowledge(sealed, s.id, execution, evidence)
		}
		require.NoError(t, again())
		return again
	}
	var duplicate func() error
	for _, s := range w.shards[:2] {
		_, err := w.deliver(s, legs[s.id])
		require.NoError(t, err)
		repeat := submit(s)
		if s.id == 0 {
			duplicate = repeat
		}
	}
	before := lagging.root()
	_, err := w.deliver(lagging, legs[2])
	require.ErrorIs(t, err, errCurrentLocalDependency)
	require.Equal(t, before, lagging.root())
	ackKey, ackValue := sp237AckItem(lagging, binding)
	require.Empty(t, lagging.value(core.SystemAccountAddress, ackKey))

	bitmap := func() []byte {
		_, progress, observeErr := w.life.phases.observe(sealed)
		require.NoError(t, observeErr)
		return append([]byte(nil), progress.bitmap...)
	}
	two := bitmap()
	// Asked again and again, with nothing new: never complete. Time and
	// earlier messages are not evidence.
	for i := 0; i < 3; i++ {
		w.denied("the seal phase with one bit clear", func() error { return w.life.phases.complete(sealed) })
		require.NoError(t, duplicate(), "a duplicate acknowledgement is the same acknowledgement")
		require.Equal(t, two, bitmap())
	}
	first, second := w.shards[0], w.shards[1]
	second.settle()
	w.block.hash, w.block.header = second.f.bHash, second.f.w.Consumer
	secondKey, _ := sp237AckItem(second, binding)
	w.denied("another shard's evidence under this shard's name", func() error {
		return w.life.phases.acknowledge(sealed, lagging.id, second.f.hash(second.f.w.Account.ExecutedHeader), sp223Evidence(t, second.witness(secondKey)))
	})
	other := w.sealed()
	other.dependencies = sp226Hash([]byte("another dependency set"))
	// The shard holds no item for such a phase; its real evidence does not
	// serve it either.
	otherKey, _ := sp237AckItem(first, w.binding(other))
	require.Empty(t, first.value(core.SystemAccountAddress, otherKey))
	w.denied("an acknowledgement of a phase committing another dependency hash", func() error {
		return w.life.phases.acknowledge(other, first.id, firstExecution, firstEvidence)
	})
	require.Equal(t, two, bitmap())

	// Restart: the metachain store is committed and reopened and every owner
	// rebuilt; the shards likewise. The decisions are the same.
	store := w.f.x.f.store
	root, err := store.Commit()
	require.NoError(t, err)
	require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	w.build(newCanonicalTestFixture(t, 0, core.MetachainShardId).reader)
	for _, s := range w.shards {
		s.restart()
	}
	require.Equal(t, two, bitmap())
	w.denied("the seal phase after restart, one bit clear", func() error { return w.life.phases.complete(sealed) })
	before = lagging.root()
	_, err = w.deliver(lagging, legs[2])
	require.ErrorIs(t, err, errCurrentLocalDependency, "the dependency is still not there after restart")
	require.Equal(t, before, lagging.root())

	// The dependency arrives. The same call is driven again for that shard.
	qualRecordPut(t, lagging.store, key, material)
	lagging.commit()
	redriven := &vmcommon.VMOutput{}
	_, err = w.origin.Redrive(redriven, []byte(sp237Token), 1, "SETUP_SEALED", binding, 2, 1<<20)
	require.NoError(t, err)
	again := sp232Transfers(redriven)
	require.Len(t, again, 1)
	require.Equal(t, legs[2].Data, again[0].Data, "the same replication object")
	_, err = w.deliver(lagging, again[0])
	require.NoError(t, err)
	require.Equal(t, sp237Record(sp237Token, 1, "SETUP_SEALED"), lagging.sp237Held(sp237Token))
	require.Equal(t, ackValue, lagging.value(core.SystemAccountAddress, ackKey))
	sealedRoot := lagging.commit()
	for _, late := range []vmcommon.OutputTransfer{legs[2], again[0]} {
		_, err = w.deliver(lagging, late)
		require.NoError(t, err)
		require.Equal(t, sealedRoot, lagging.commit(), "no second transition on the shard")
	}
	last := submit(lagging)
	full := bitmap()
	require.NotEqual(t, two, full)
	require.NoError(t, last())
	require.Equal(t, full, bitmap(), "the bit is set once")
	require.NoError(t, w.life.phases.complete(sealed))
	require.Equal(t, sp237Record(sp237Token, 1, "SETUP_SEALED"), w.held(), "the metachain's own record did not move again")
}

// No circular bootstrap condition (owner decision entry 52, point 26-B). The
// first acknowledgement of the setup family needs the CEB's body, every
// dependency and the current pointer in the shard's own state. Each of them
// reaches the shard by a delivery that needs nothing the shard has yet to
// acknowledge: the writer asks for no acknowledgement, no phase and no check,
// only that a pointer follows its body. The metachain creates the first phase
// from its own state alone. So the order is: delivery, the metachain's phase,
// the shard's first acknowledgement; and nothing in it waits for a later step.
func TestQualSP226FirstSetupAcknowledgementNeedsNoEarlierAcknowledgement(t *testing.T) {
	w := sp237New(t)
	references := sp226LifecycleReferences()
	materials := sp226LifecycleMaterials()
	commitment := sp226Commitment(references)
	token := []byte(sp237Token)
	ready := w.ready()
	readyBinding := w.binding(ready)

	// The shards as activation leaves a shard that has received nothing of the
	// CEB yet: a member token, its lifecycle record, no CEB replica, no
	// acknowledgement of any phase.
	for _, s := range w.shards {
		for _, r := range references {
			qualRecordPut(t, s.store, sp226MaterialKey(r), nil)
		}
		qualRecordPut(t, s.store, sp226BodyKey(sp237Token, 1), nil)
		qualRecordPut(t, s.store, sp237Pointer(sp237Token), nil)
		s.commit()
		ackKey, _ := sp237AckItem(s, readyBinding)
		require.Empty(t, s.value(core.SystemAccountAddress, ackKey))
		require.Equal(t, sp237Record(sp237Token, 1, "SETUP"), s.sp237Held(sp237Token))
	}
	check := func(s *sp232Shard) error {
		return w.seals[s.id].Dependencies().VerifyCurrent(token, 1, w.f.hash, commitment)
	}
	for _, s := range w.shards {
		require.ErrorIs(t, check(s), errCurrentLocalDependency, "shard %d has nothing of the CEB", s.id)
	}
	// No phase exists on the metachain either.
	_, _, err := w.life.phases.observe(ready)
	require.Error(t, err)

	// Delivery. It runs with no phase on the metachain, with nothing
	// acknowledged on the shard, and without the dependency check. The writer
	// must verify the body identity, but need not verify dependency material.
	// Shard 0 receives in the natural order,
	// shard 1 the dependencies last, shard 2 the dependencies in reverse.
	deliver := func(s *sp232Shard, order string) {
		gate := w.seals[s.id].Dependencies()
		decoder := sp226DecoderOf(gate)
		decoder.currentErr, decoder.dependencyErr = errors.New("identity refused"), errors.New("not asked")
		n := &sp226Node{t: t, store: s.store, gate: gate}
		requireReplicaRefusal(n, "delivery cannot persist an identity refused by the decoder", func() error {
			hash, e := gate.installBody(token, 1, w.f.x.genesis)
			require.Nil(t, hash)
			return e
		})
		decoder.currentErr = nil
		before := decoder.currents
		verified := decoder.verified
		dependencies := func(reverse bool) {
			for i := range references {
				r := references[i]
				if reverse {
					r = references[len(references)-1-i]
				}
				require.NoError(t, gate.installDependency(r, materials[string(r.Kind)]))
			}
		}
		body := func() {
			hash, e := gate.installBody(token, 1, w.f.x.genesis)
			require.NoError(t, e)
			require.Equal(t, w.f.hash, hash)
		}
		pointer := func() {
			decoder.currentErr = errors.New("identity refused")
			requireReplicaRefusal(n, "delivery cannot publish an identity refused by the decoder", func() error {
				return gate.installCurrent(token, 1, w.f.hash)
			})
			decoder.currentErr = nil
			require.NoError(t, gate.installCurrent(token, 1, w.f.hash))
		}
		checkDelivery := func() {
			require.Equal(t, before+3, decoder.currents, "one identity check for the body, and one for each pointer attempt")
			require.Equal(t, verified, decoder.verified, "delivery asks the decoder nothing about dependency material")
		}
		switch order {
		case "dependencies, body, pointer":
			dependencies(false)
			body()
			pointer()
			checkDelivery()
		case "body, pointer, dependencies":
			require.ErrorIs(t, gate.installCurrent(token, 1, w.f.hash), errCurrentLocalDependency, "the one ordering rule: no pointer before its body")
			body()
			pointer()
			checkDelivery()
			decoder.currentErr, decoder.dependencyErr = nil, nil
			require.ErrorIs(t, check(s), errCurrentLocalDependency, "body and pointer without the dependencies are not enough")
			decoder.dependencyErr = errors.New("not asked")
			// Delivery of the remaining dependencies still asks the decoder nothing.
			before, verified = decoder.currents, decoder.verified
			dependencies(false)
			require.Equal(t, before, decoder.currents)
			require.Equal(t, verified, decoder.verified)
		default:
			dependencies(true)
			body()
			pointer()
			checkDelivery()
		}
		decoder.currentErr, decoder.dependencyErr = nil, nil
		s.commit()
		ackKey, _ := sp237AckItem(s, readyBinding)
		require.Empty(t, s.value(core.SystemAccountAddress, ackKey), "delivery acknowledges nothing")
	}
	deliver(w.shards[0], "dependencies, body, pointer")
	deliver(w.shards[1], "body, pointer, dependencies")
	deliver(w.shards[2], "reversed dependencies, body, pointer")
	_, _, err = w.life.phases.observe(ready)
	require.Error(t, err, "delivery created no phase")

	// The metachain's first phase: from its own state, before any shard
	// acknowledged anything.
	require.NoError(t, w.life.phases.create(ready))

	// The first acknowledgement ever of each shard. The readiness producer is
	// another row's; what this row requires of it is the check, which now
	// holds on every shard.
	for _, s := range w.shards {
		require.NoError(t, check(s), "shard %d", s.id)
		w.produce(ready, s)
		require.NoError(t, w.acknowledge(ready, s))
	}
	require.NoError(t, w.life.phases.complete(ready))

	// And on from there with the real seal call, which asks the same check.
	require.NoError(t, w.advance("SETUP_SEALED", ready))
	sealed := w.sealed()
	require.NoError(t, w.life.phases.create(sealed))
	binding := w.binding(sealed)
	legs := w.replicate("SETUP_SEALED", binding)
	for _, s := range w.shards {
		_, err = w.deliver(s, legs[s.id])
		require.NoError(t, err)
		require.NoError(t, w.acknowledge(sealed, s))
	}
	require.NoError(t, w.life.phases.complete(sealed))
}
