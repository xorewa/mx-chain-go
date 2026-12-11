package drwa

import (
	"bytes"
	"fmt"
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// S11 measurement is intentionally independent of price selection. Existing
// isolated component worlds supply fixture prices and provenance; the meter
// forwards to real AccountsDB/account data handlers. No fee collector,
// transport, admission, or authoritative funding source is invented.
// Only explicitly registered test instances select the alternate native trie
// geometry. All other tests keep their original flags (including parallel
// tests); subordinate fixtures pass the same *testing.T to the constructor.
type s11Geometry struct {
	balanced    bool
	builds      int
	resources   *s11Resources
	setupCommit func(*qualNativeStore, uint32, func() error)
}

var s11Geometries sync.Map // *testing.T -> *s11Geometry

func s11GeometryFor(t *testing.T) *s11Geometry {
	v, ok := s11Geometries.Load(t)
	if !ok {
		return nil
	}
	return v.(*s11Geometry)
}

// Proof builders take physical keys; the verifier still receives the logical
// key and traverses the real data handler. This matches the existing native
// result-account two-mode fixtures; no check in the reader is bypassed.
func s11PhysicalKey(t *testing.T, hash func([]byte) []byte, key []byte) []byte {
	if geometry := s11GeometryFor(t); geometry != nil && geometry.balanced {
		return hash(key)
	}
	return key
}

type s11Measure struct {
	t               *testing.T
	class, scenario string
}

// run is also the S10 adapter boundary: once the reviewed D01 owner and
// replica/ACK contract exist, pass each actual owner call and its store here.
// Work is logical account operations and bytes, not physical trie nodes,
// elapsed time, gas used, or state growth. Emitted and return bytes are the
// actual VM fields, not a serialized network envelope. No price conversion.
func (m s11Measure) run(store *qualNativeStore, phase, path string, shard uint32, readonly bool,
	run func() (*vmcommon.VMOutput, error)) *vmcommon.VMOutput {
	m.t.Helper()
	root, journal := qualSP224State(m.t, store)
	meter, restore := sp238AdminMeter(store)
	defer restore()
	var output *vmcommon.VMOutput
	geom := s11GeometryFor(m.t)
	var resourceStart s11ResourceStart
	if geom != nil && geom.resources != nil {
		meter.resources = geom.resources
		resourceStart = geom.resources.begin(m.t)
		defer geom.resources.stop()
	}
	work := meter.measure(m.t, func() error {
		var err error
		output, err = run()
		return err
	})
	if geom != nil && geom.resources != nil {
		geom.resources.finish(m, resourceStart, phase, path, shard, output)
	}
	restore()
	after, entries := qualSP224State(m.t, store)
	if readonly {
		require.Equal(m.t, root, after)
		require.Equal(m.t, journal, entries)
		require.Zero(m.t, work.Writes)
		require.Zero(m.t, work.Saves)
	} else {
		require.NotZero(m.t, work.Writes, phase)
		require.NotEqual(m.t, root, after, phase)
	}
	if phase == "source-insufficient" {
		// An underfunded source refuses before even loading an account.
		require.Equal(m.t, sp238Work{}, work)
	} else {
		require.Positive(m.t, work.Reads+work.Writes, phase)
	}
	legs, dataBytes, asyncBytes, returnBytes := 0, 0, 0, 0
	if output != nil {
		require.Equal(m.t, vmcommon.Ok, output.ReturnCode)
		for _, account := range output.OutputAccounts {
			for _, transfer := range account.OutputTransfers {
				legs++
				dataBytes += len(transfer.Data)
				asyncBytes += len(transfer.AsyncData)
			}
		}
		for _, field := range output.ReturnData {
			returnBytes += len(field)
		}
	}
	geometry := s11GeometryFor(m.t)
	require.NotNil(m.t, geometry)
	if geometry.resources != nil && !readonly && entries == 0 && store.backing.Has(after) == nil {
		m.checkpoint(store, "after-"+phase, shard)
	}
	m.t.Logf("S11_WORK\t%s\t%s\t%t\t%s\t%d\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d",
		m.class, m.scenario, geometry.balanced, phase, shard, path, work.Loads, work.Saves, work.Reads, work.ReadBytes,
		work.Writes, work.WrittenBytes, legs, dataBytes, asyncBytes, returnBytes)
	return output
}

func (m s11Measure) state(store *qualNativeStore, phase, path string, shard uint32, readonly bool, run func() error) {
	m.run(store, phase, path, shard, readonly, func() (*vmcommon.VMOutput, error) { return nil, run() })
}

func (m s11Measure) delivery(store *qualNativeStore, shard uint32, path string, provided uint64,
	call func() (*vmcommon.VMOutput, error)) *vmcommon.VMOutput {
	measured := func() (*vmcommon.VMOutput, error) {
		o, e := call()
		if e == nil && o != nil {
			m.gas("destination-input-output", provided, o.GasRemaining)
		}
		return o, e
	}
	a := m.run(store, "destination", path, shard, false, measured)
	require.NotNil(m.t, a)
	b := m.run(store, "destination-replay", path, shard, true, measured)
	require.Equal(m.t, a, b)
	return a
}

func s11Registry(t *testing.T) { s11RegistryWith(t, sp238Token, "", false) }
func s11RegistryWith(t *testing.T, token, family string, maximum bool) {
	scenario := "registration-member"
	if maximum {
		scenario = "record-size-maximum"
	}
	m := s11Measure{t, RegistryDeltaCarrierClass, scenario}
	const shards = uint32(3)
	base := sp279NewRegistry(t, shards)
	effects, err := NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: base.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: base.hasher, Block: base.block, Funding: base.funding, Gas: func() uint64 { return 0 }, Shards: shards, Limits: base.limits, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, base.registration.SetCarrierFunding(base.funding))
	require.NoError(t, base.registration.SetRegistrationEffects(effects))
	gas := sp279Total(sp279Delta, shards)
	// The existing registration-member measurement excludes the fixture
	// creator's work; nine withheld ordinary creator outputs exercise the
	// real registration effect owner. No actual token issuance is claimed.
	creator := func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
		if maximum {
			return []byte(token), sp238ERealCreatorResults(token, family, shards, gas), nil
		}
		out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: gas, OutputAccounts: map[string]*vmcommon.OutputAccount{}}
		index := uint32(0)
		for _, fn := range []string{vmcommon.BuiltInFunctionESDTSetBurnRoleForAll, core.ESDTSetTokenType, vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll} {
			for id := uint32(0); id < shards; id++ {
				addr := registryDeltaSystemAddress(id)
				a := out.OutputAccounts[string(addr)]
				if a == nil {
					a = &vmcommon.OutputAccount{Address: addr, BalanceDelta: big.NewInt(0)}
					out.OutputAccounts[string(addr)] = a
				}
				index++
				a.OutputTransfers = append(a.OutputTransfers, vmcommon.OutputTransfer{Index: index, Value: big.NewInt(0), Data: []byte(fn + "@" + hexEncode([]byte(token))), SenderAddress: bytes.Clone(core.ESDTSCAddress)})
			}
		}
		return []byte(token), out, nil
	}
	out := m.run(base.store, "source", "RegistryRegistration.RegisterToken+RollbackContainment.Commit", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		if e := base.registration.RegisterToken(creator); e != nil {
			return nil, e
		}
		_, outputs, e := base.boundary.Commit()
		require.Len(t, outputs, 1)
		m.gas("withheld-creator-output", gas, outputs[0].GasRemaining)
		return outputs[0], e
	})
	deltas := sp279Deltas(t, out)
	require.Len(t, deltas, 3)
	if maximum {
		key, e := effects.key([]byte(token))
		require.NoError(t, e)
		account, e := effects.codec.state.systemAccount()
		require.NoError(t, e)
		raw, _, e := account.RetrieveValue(key)
		require.NoError(t, e)
		require.Len(t, raw, 1108)
	}
	redrive := m.run(base.store, "redrive", "RegistrationEffectsOwner.Redrive", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		v := &vmcommon.VMOutput{}
		left, e := effects.Redrive(v, []byte(token), 1, uint64(1<<20))
		require.Equal(t, uint64(1<<20)-sp279Delta.Source-sp279Leg(sp279Delta), left)
		m.gas("source-reservation", 1<<20, left)
		return v, e
	})
	require.Equal(t, deltas[1].Data, sp279Deltas(t, redrive)[1].Data)
	for id := uint32(0); id < shards; id++ {
		store := qualContainmentStore(t)
		r, e := NewShardRegistry(store, id)
		require.NoError(t, e)
		require.NoError(t, r.BeginExecution())
		a := m.delivery(store, id, "ShardRegistry.DeltaFunction", deltas[id].GasLimit, func() (*vmcommon.VMOutput, error) {
			return r.DeltaFunction().ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(id), deltas[id], "measurement"))
		})
		require.Equal(t, [][]byte{[]byte(token), make([]byte, 8)}, a.ReturnData)
		require.Equal(t, sp279Delta.Completion+sp279Delta.Success, a.GasRemaining)
		for _, replay := range []bool{false, true} {
			phase := "completion"
			if replay {
				phase = "completion-replay"
			}
			m.state(base.store, fmt.Sprintf("%s/leg-%d", phase, id), "RegistrationEffectsOwner.Acknowledge", core.MetachainShardId, replay, func() error {
				in := sp279Callback(token, 0, id, a.GasRemaining)
				in.Arguments = append([][]byte{{byte(a.ReturnCode)}}, a.ReturnData...)
				ack, res, e := effects.Acknowledge(in)
				m.gas("callback-completion", in.GasProvided, res.Remaining)
				require.Equal(t, &RegistryAcknowledgment{Shard: id, TokenID: []byte(token), Ordinal: 0}, ack)
				require.Equal(t, !replay, res.Applied)
				require.Equal(t, id == 2, res.Terminal)
				return e
			})
		}
		m.persist(store, "destination-batch", id, nil)
	}
	m.persist(base.store, "source-completions", core.MetachainShardId, nil)
}

func s11Admin(t *testing.T) {
	m := s11Measure{t, AdminEffectCarrierClass, "limited-transfer"}
	w := sp232New(t)
	request := w.limited()
	open, err := NewOpenEffects(ArgsOpenEffects{Accounts: w.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.meta.hasher, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, w.effects.SetOpenEffects(open))
	require.NoError(t, open.Initialize(request.TokenID))
	m.state(w.meta.store, "source-insufficient", "AdminEffects.Open", core.MetachainShardId, true, func() error {
		v := &vmcommon.VMOutput{}
		id, left, e := w.effects.Open(v, request, uint64(100+len(request.Legs)*sp232LegGas-1))
		require.ErrorIs(t, e, ErrCarrierUnderfunded)
		require.Nil(t, id)
		require.Zero(t, left)
		require.Equal(t, &vmcommon.VMOutput{}, v)
		m.gas("insufficient-refusal-not-debit", uint64(100+len(request.Legs)*sp232LegGas-1), left)
		return nil
	})
	var id []byte
	out := m.run(w.meta.store, "source", "AdminEffects.Open", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		v := &vmcommon.VMOutput{}
		var remaining uint64
		var e error
		id, remaining, e = w.effects.Open(v, request, uint64(100+len(request.Legs)*sp232LegGas+5))
		require.NoError(t, e)
		require.Equal(t, uint64(5), remaining)
		m.gas("source-reservation", uint64(100+len(request.Legs)*sp232LegGas+5), remaining)
		return v, e
	})
	legs := sp232Transfers(out)
	require.Len(t, legs, 3)
	count, _, e := open.Read(request.TokenID)
	require.NoError(t, e)
	require.EqualValues(t, 1, count)
	redrive := m.run(w.meta.store, "redrive", "AdminEffects.Redrive", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		v := &vmcommon.VMOutput{}
		left, e := w.effects.Redrive(v, id, 1, 1<<20)
		m.gas("source-reservation", 1<<20, left)
		return v, e
	})
	require.Len(t, sp232Transfers(redrive), 1)
	require.Equal(t, legs[1].Data, sp232Transfers(redrive)[0].Data)
	for shard := uint32(0); shard < 3; shard++ {
		s := w.shards[shard]
		a := m.delivery(s.store, shard, "AdminEffectFunction.ProcessBuiltinFunction", legs[shard].GasLimit, func() (*vmcommon.VMOutput, error) { return s.deliver(legs[shard]) })
		require.Equal(t, [][]byte{[]byte(AdminEffectFunctionName), id, w.envelope(legs[shard]).legID}, a.ReturnData)
		require.Equal(t, sp232TokenItem(true), s.value(core.SystemAccountAddress, append([]byte(adminTokenKeyPrefix), sp232Token...)))
		m.state(w.meta.store, fmt.Sprintf("answer/leg-%d", shard), "AdminEffects.Answer", core.MetachainShardId, true, func() error {
			used, e := w.effects.Answer(sp238EAnswer(shard, a.GasRemaining, a.ReturnData...))
			require.Equal(t, sp232Price().Success, used)
			m.gas("answer-reported-work", a.GasRemaining, a.GasRemaining-used)
			return e
		})
		m.persist(s.store, "destination-batch", shard, func() error { s.settle(); return nil })
		proof := w.evidence(s, id, shard)
		// Native proof verification against the existing fixture's retained
		// result; not independently authenticated operational evidence.
		m.state(w.meta.store, fmt.Sprintf("completion/leg-%d", shard), "AdminEffects.Acknowledge", core.MetachainShardId, false, func() error {
			progress, e := w.effects.Acknowledge(id, shard, proof, 35)
			m.gas("callback-completion", 35, progress.Remaining)
			m.proof("canonical-acknowledgement", proof)
			require.True(t, progress.Applied)
			require.Equal(t, shard == 2, progress.Closed)
			return e
		})
	}
	count, _, e = open.Read(request.TokenID)
	require.NoError(t, e)
	require.Zero(t, count)
	m.persist(w.meta.store, "source-effect-batch", core.MetachainShardId, nil)
}

func s11Bootstrap(t *testing.T) {
	c := sp238ChainNew(t)
	require.NoError(t, c.records.create(c.tr))
	c.ready()
	s11BootstrapWorld(t, c, "readiness")
}
func s11BootstrapWorld(t *testing.T, c *sp238Chain, scenario string) {
	m := s11Measure{t, BootstrapStateCarrierClass, scenario}
	_, e := c.meta.store.Commit()
	require.NoError(t, e)
	total := sp279Total(sp238ChainPrice, 3)
	out := m.run(c.meta.store, "source", "BootstrapStateOrigin.Replicate", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		v := &vmcommon.VMOutput{}
		left, e := c.origin.Replicate(v, c.token, total)
		m.gas("source-reservation", total, left)
		return v, e
	})
	legs := sp232Transfers(out)
	require.Len(t, legs, 3)
	redrive := m.run(c.meta.store, "redrive", "BootstrapStateOrigin.Redrive", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		v := &vmcommon.VMOutput{}
		left, e := c.origin.Redrive(v, c.token, 2, total)
		m.gas("source-reservation", total, left)
		return v, e
	})
	require.Len(t, sp232Transfers(redrive), 1)
	require.Equal(t, legs[2].Data, sp232Transfers(redrive)[0].Data)
	for id := uint32(0); id < 3; id++ {
		a := m.delivery(c.shards[id].store, id, "BootstrapState.Function", legs[id].GasLimit, func() (*vmcommon.VMOutput, error) {
			return c.owners[id].Function().ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(id), legs[id], "measurement"))
		})
		require.NotEmpty(t, a.ReturnData)
		cb := sp238Callback(BootstrapStateFunctionName, c.token, id, sp238ChainPrice.Success+sp238ChainPrice.Completion)
		m.state(c.meta.store, fmt.Sprintf("completion/leg-%d", id), "BootstrapStateOrigin.Outcome", core.MetachainShardId, false, func() error {
			_, _, res, e := c.origin.Outcome(cb)
			m.gas("callback-completion", cb.GasProvided, res.Remaining)
			require.True(t, res.Applied)
			require.Equal(t, id == 2, res.Terminal)
			return e
		})
		m.persist(c.shards[id].store, "destination-batch", id, nil)
	}
	m.persist(c.meta.store, "source-effect-batch", core.MetachainShardId, nil)
}

func s11Activation(t *testing.T) {
	m := s11Measure{t, ActivationStateCarrierClass, "original-activation-combined"}
	r := sp238ReplicatedNew(t, false)
	if s11GeometryFor(t).resources != nil {
		// Same registered names the factory installs; otherwise a native
		// processor treats a zero-value carrier as informative and drops it.
		r.e.r.w.confirmEpoch()
		require.NoError(t, InstallMetachainCarrierNames(r.e.r.w.builtIns))
	}
	store := r.e.r.w.store.qualNativeStore
	out := m.run(store, "source", "ActivationIngress+ActivationStateOrigin (combined)", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		code, e := r.runActivation()
		require.Equal(t, vmcommon.Ok, code)
		m.gas("activation-post-driver-budget", r.available, r.initial.GasRemaining)
		return r.initial, e
	})
	m.activationProcessor(r.e.r.w, out)
	legs := sp232Transfers(out)
	require.Len(t, legs, 3)
	redrive := m.run(store, "redrive", "ActivationStateOrigin.Redrive", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		v := &vmcommon.VMOutput{}
		left, e := r.origin.Redrive(v, r.e.token, 2, r.materials, sp238ActivationTotal)
		m.gas("source-reservation", sp238ActivationTotal, left)
		return v, e
	})
	require.Len(t, sp232Transfers(redrive), 1)
	require.Equal(t, legs[2].Data, sp232Transfers(redrive)[0].Data)
	for id := uint32(0); id < 3; id++ {
		_, args := sp238Arguments(t, legs[id])
		input := r.call(id, args...)
		if s11GeometryFor(t).resources != nil {
			input = sp232Input(t, registryDeltaSystemAddress(id), legs[id], "measurement")
		}
		a := m.delivery(r.chain.shards[id].store, id, "ActivationState.Function", input.GasProvided, func() (*vmcommon.VMOutput, error) {
			return r.owners[id].Function().ProcessBuiltinFunction(nil, nil, input)
		})
		require.NotEmpty(t, a.ReturnData)
		cb := sp238Callback(ActivationStateFunctionName, r.e.token, id, sp232Price().Success+sp232Price().Completion)
		m.state(store, fmt.Sprintf("completion/leg-%d", id), "ActivationStateOrigin.Outcome", core.MetachainShardId, false, func() error {
			_, _, res, e := r.origin.Outcome(cb)
			m.gas("callback-completion", cb.GasProvided, res.Remaining)
			require.True(t, res.Applied)
			require.Equal(t, id == 2, res.Terminal)
			return e
		})
		m.persist(r.chain.shards[id].store, "destination-batch", id, nil)
	}
	m.persist(store, "source-effect-batch", core.MetachainShardId, nil)
}

func s11Setup(t *testing.T, plan string) { s11SetupWorld(t, plan, plan, sp238SSetupMetaNew(t, plan)) }
func s11SetupWorld(t *testing.T, plan, scenario string, w *sp238SSetupMeta) {
	token := w.token()
	var readyLegs []vmcommon.OutputTransfer
	ready := sp238SReady(t, w.ceb)
	quiescent := sp238SBinding(w.ceb, "DRWAQuiescenceAck", "SETUP_SEALED", "SETUP_SEALED", w.ceb.commitment(t))
	for _, phase := range []string{"SETUP_READY_ACK", "DRWAQuiescenceAck"} {
		m := s11Measure{t, SetupPhaseCarrierClass, scenario + "/" + phase}
		binding, statePrefix, nonce := ready, setupReadinessStatePrefix, uint64(9)
		if phase == "DRWAQuiescenceAck" {
			binding, statePrefix, nonce = quiescent, setupQuiescenceStatePrefix, 13
			// Existing isolated fixture: the lifecycle owner has advanced
			// the metachain. Real local readiness and seal run below.
			qualRecordPut(t, w.meta.store, sp238SLifecycleKey(string(token)), sp238SLifecycle(string(token), 1, "SETUP_SEALED"))
			_, e := w.meta.store.Commit()
			require.NoError(t, e)
		}
		out := m.run(w.meta.store, "source", "SetupOrigin.OpenPhase", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
			v := &vmcommon.VMOutput{}
			left, e := w.origin.OpenPhase(v, token, phase, 1<<20)
			m.gas("source-reservation", 1<<20, left)
			return v, e
		})
		legs := sp232Transfers(out)
		require.Len(t, legs, 3)
		if phase == "SETUP_READY_ACK" {
			readyLegs = legs
		}
		redrive := m.run(w.meta.store, "redrive", "SetupOrigin.Redrive", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
			v := &vmcommon.VMOutput{}
			left, e := w.origin.Redrive(v, token, phase, 1, 1<<20)
			m.gas("source-reservation", 1<<20, left)
			return v, e
		})
		require.Len(t, sp232Transfers(redrive), 1)
		require.Equal(t, legs[1].Data, sp232Transfers(redrive)[0].Data)
		m.persist(w.meta.store, "source-and-redrive", core.MetachainShardId, func() error { _, e := w.meta.store.Commit(); return e })
		tr, e := w.origin.transition(token, phase)
		require.NoError(t, e)
		ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, binding), sp238SItemKey(statePrefix, binding)
		for id := uint32(0); id < 3; id++ {
			var a *vmcommon.VMOutput
			geometry := s11GeometryFor(t)
			if geometry.resources != nil {
				geometry.setupCommit = func(store *qualNativeStore, shard uint32, commit func() error) {
					m.persist(store, "destination-batch", shard, commit)
				}
			}
			shard := w.shard(id, nonce, func(s *sp238SSetupShard) {
				setup := s.setup(true)
				if phase == "DRWAQuiescenceAck" {
					s.deliver(setup.Function(), readyLegs[id])
					require.Equal(t, quiescent, sp238SSeal(t, s.node, w.ceb))
				}
				a = m.delivery(s.node.store, id, "SetupShard.Function", legs[id].GasLimit, func() (*vmcommon.VMOutput, error) {
					return setup.Function().ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(id), legs[id], "setup call hash"))
				})
			})
			geometry.setupCommit = nil
			require.Equal(t, [][]byte{[]byte("DRWASetupPhase"), token, {0, 0, 0, 0, 0, 0, 0, 1}, []byte(phase)}, a.ReturnData)
			m.checkpoint(shard.node.store, "destination-committed", id)
			m.state(w.meta.store, fmt.Sprintf("completion/leg-%d", id), "SetupOrigin.Outcome", core.MetachainShardId, false, func() error {
				cb := sp237Callback(id, a)
				outcome, res, e := w.origin.Outcome(cb)
				m.gas("callback-completion", cb.GasProvided, res.Remaining)
				require.Equal(t, &SetupPhaseOutcome{Shard: id, TokenID: token, Epoch: 1, Phase: phase}, outcome)
				require.True(t, res.Applied)
				require.Equal(t, id == 2, res.Terminal)
				return e
			})
			extra := [][]byte{shard.evidence(t, stateKey)}
			var ackProof []byte
			if s11GeometryFor(t).resources != nil {
				ackProof = shard.evidence(t, ackKey)
			}
			m.state(w.meta.store, fmt.Sprintf("presentation/leg-%d", id), "PhaseAcknowledgements.Acknowledge", core.MetachainShardId, false, func() error {
				m.proof("setup-presentation-acknowledgement", ackProof)
				m.proof("setup-presentation-extra", extra...)
				if s11GeometryFor(t).resources == nil {
					return w.present(phase, shard, ackKey, extra)
				}
				w.meta.block.hash, w.meta.block.header = shard.f.bHash, shard.f.w.Consumer
				return w.presenter.Acknowledge(ConvergenceFamilySetup, phase, w.token(), shard.shard, shard.origin, ackProof, extra)
			})
			require.Equal(t, int(id)+1, w.credited(tr))
		}
		m.persist(w.meta.store, "completion-and-presentation", core.MetachainShardId, func() error { _, e := w.meta.store.Commit(); return e })
	}
}

func s11Seal(t *testing.T) {
	m := s11Measure{t, LifecycleSealCarrierClass, "seal-owner-isolated"}
	w := sp237New(t)
	ready, sealed := w.ready(), w.sealed()
	require.NoError(t, w.life.phases.create(ready))
	for _, shard := range w.shards {
		w.produce(ready, shard)
		require.NoError(t, w.acknowledge(ready, shard))
	}
	require.NoError(t, w.life.phases.complete(ready))
	require.NoError(t, w.advance("SETUP_SEALED", ready))
	require.NoError(t, w.life.phases.create(sealed))
	binding, token := w.binding(sealed), []byte(sp237Token)
	store := w.f.x.f.store
	out := m.run(store, "source", "LifecycleSealOrigin.Replicate", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		v := &vmcommon.VMOutput{}
		left, e := w.origin.Replicate(v, token, 1, "SETUP_SEALED", binding, 1<<20)
		m.gas("source-reservation", 1<<20, left)
		return v, e
	})
	legs := sp232Transfers(out)
	require.Len(t, legs, 3)
	redrive := m.run(store, "redrive", "LifecycleSealOrigin.Redrive", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		v := &vmcommon.VMOutput{}
		left, e := w.origin.Redrive(v, token, 1, "SETUP_SEALED", binding, 2, 1<<20)
		m.gas("source-reservation", 1<<20, left)
		return v, e
	})
	require.Len(t, sp232Transfers(redrive), 1)
	require.Equal(t, legs[2].Data, sp232Transfers(redrive)[0].Data)
	for id := uint32(0); id < 3; id++ {
		a := m.delivery(w.shards[id].store, id, "LifecycleSeal.Function (isolated setup readiness input)", legs[id].GasLimit, func() (*vmcommon.VMOutput, error) {
			return w.seals[id].Function().ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(id), legs[id], "seal result hash"))
		})
		m.state(store, fmt.Sprintf("completion/leg-%d", id), "LifecycleSealOrigin.Outcome", core.MetachainShardId, false, func() error {
			cb := sp237Callback(id, a)
			_, res, e := w.origin.Outcome(cb)
			m.gas("callback-completion", cb.GasProvided, res.Remaining)
			require.True(t, res.Applied)
			require.Equal(t, id == 2, res.Terminal)
			return e
		})
		m.persist(w.shards[id].store, "destination-batch", id, nil)
	}
	m.persist(store, "source-effect-batch", core.MetachainShardId, nil)
	// Real setup readiness owner, independently measured on the existing
	// richer setup world (not added to the isolated measurement above).
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		_, ceb, shards := sp238SShards(t, plan)
		for _, n := range shards {
			sp238SMadeReady(t, n, ceb)
			_, e := n.store.Commit()
			require.NoError(t, e)
			effects, e := NewOpenEffects(ArgsOpenEffects{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: sp238SCodec(t, n.store).hasher, RecordBytes: 4096})
			require.NoError(t, e)
			setup, e := NewSetupShard(ArgsSetupShard{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: sp238SCodec(t, n.store).hasher, Coordinator: n.coord, RecordBytes: 4096, AmountBytes: 32, Dependencies: n.gate, Effects: effects})
			require.NoError(t, e)
			seal := sp238SSealOwner(t, n, setup)
			real := s11Measure{t, LifecycleSealCarrierClass, "real-setup-owner/" + plan}
			call := sp237Seal(n.shard, sp238SToken, 1, "SETUP_SEALED", sp238SSealBinding(t, ceb))
			real.delivery(n.store, n.shard, "LifecycleSeal.Function+SetupShard readiness", call.GasProvided, func() (*vmcommon.VMOutput, error) {
				return seal.Function().ProcessBuiltinFunction(nil, nil, call)
			})
			require.Equal(t, sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"), n.value(sp238SLifecycleKey(sp238SToken)))
			real.persist(n.store, "destination-batch", n.shard, nil)
		}
	}
}

func s11Emergency(t *testing.T) {
	m := s11Measure{t, emergencyHeadCarrierClass, "initial-token-head"}
	all := qualSP227Rosters(t)
	evidence := &f1EmergencyEvidence{shards: map[uint32]*EmergencyHeadOwner{}}
	w := f1EmergencyNew(t, core.MetachainShardId, evidence, all)
	evidence.meta = w.o
	token := []byte("RWA-abcdef")
	subject := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	b := w.n.next(false)
	require.NoError(t, w.n.begin(b))
	p := w.proposal(subject, EmergencyInitialize, 0)
	m.state(w.n.store, "original-stage", "EmergencyHeadOwner.StageToken / FinalityImport.Stage", core.MetachainShardId, false, func() error {
		m.proof("emergency-certificate", p.Authorization)
		return w.o.StageToken(p, func(g uint64) error { m.gas("stage-charge-request-not-payment", g, 0); return nil })
	})
	m.state(w.n.store, "original-finalization", "FinalityImport (fixture carrying headers and commit)", core.MetachainShardId, false, func() error { w.finalize(b); return nil })
	c, _, e := w.o.currentCandidate(subject)
	require.NoError(t, e)
	require.NotNil(t, c)
	key, e := w.o.key(subject)
	require.NoError(t, e)
	physical, e := w.o.heads.key("final", key)
	require.NoError(t, e)
	var locals [3]*f1EmergencyNode
	var fixtures [3]*canonicalTestFixture
	var proofs [3][]byte
	for id := uint32(0); id < 3; id++ {
		locals[id] = f1EmergencyNew(t, id, evidence, all)
		evidence.shards[id] = locals[id].o
		fixtures[id], proofs[id] = f1EmergencyCanonicalProof(t, w, id, physical)
	}
	r := &emergencyReplication{owner: w.o, funding: w.funding, reader: evidence}
	require.NoError(t, r.bindHistory())
	b = w.n.next(false)
	require.NoError(t, w.n.begin(b))
	out := m.run(w.n.store, "source", "emergencyReplication.dispatch", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		v, e := r.dispatch(subject, 1000)
		if e == nil && v != nil {
			m.gas("source-reservation", 1000, v.GasRemaining)
		}
		return v, e
	})
	require.Len(t, sp232Transfers(out), 3)
	redrive := m.run(w.n.store, "redrive", "emergencyReplication.redrive", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		v, e := r.redrive(subject, 0, 1000)
		if e == nil && v != nil {
			m.gas("source-reservation", 1000, v.GasRemaining)
		}
		return v, e
	})
	require.Len(t, sp232Transfers(redrive), 1)
	require.Equal(t, out.OutputAccounts[string(registryDeltaSystemAddress(0))].OutputTransfers[0].Data, sp232Transfers(redrive)[0].Data)
	w.n.commit(b)
	m.checkpoint(w.n.store, "source-and-redrive-committed", core.MetachainShardId)
	for id, local := range locals {
		f, proof := fixtures[id], proofs[id]
		tip := f.hash(f.w.MetaHeaders[len(f.w.MetaHeaders)-1])
		lb := local.n.next(false, tip)
		require.NoError(t, local.n.begin(lb))
		raw, e := local.n.mar.Marshal(lb)
		require.NoError(t, e)
		host, e := NewConvergenceHost(ArgsConvergenceHost{Accounts: local.n.faults, Records: local.o.codec, Reader: f.reader, Block: &sp223Block{hash: local.n.hash(lb), header: raw, epoch: lb.GetEpoch()}, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
		require.NoError(t, e)
		local.o.args.ReplicaAuthority = &emergencyCanonicalSource{owner: local.o, host: host}
		transfer := out.OutputAccounts[string(registryDeltaSystemAddress(uint32(id)))].OutputTransfers[0]
		input := sp232Input(t, registryDeltaSystemAddress(uint32(id)), transfer, "synthetic-emergency")
		m.state(local.n.store, "destination-stage", "EmergencyHeadOwner.stageCarrier", uint32(id), false, func() error {
			remaining, e := local.o.stageCarrier(input.Arguments[0], input.Arguments[1], proof, transfer.GasLimit, 2)
			require.Equal(t, uint64(11), remaining)
			m.gas("destination-input-output", transfer.GasLimit, remaining)
			m.proof("canonical-emergency-destination", proof)
			return e
		})
		current, e := local.o.CurrentHead(subject)
		require.NoError(t, e)
		require.Nil(t, current)
		m.state(local.n.store, "destination-finalization", "FinalityImport (fixture carrying headers and commit)", uint32(id), false, func() error { local.finalize(lb); return nil })
		h, e := local.o.CurrentHead(subject)
		require.NoError(t, e)
		require.Equal(t, &c.head, h)
		ackFixture, _ := f1EmergencyCanonicalProof(t, local, core.MetachainShardId, physical)
		first := w.n.next(false).(*block.MetaBlockV3)
		first.ShardInfoProposal, first.ShardInfo = ackFixture.metas[0].ShardInfoProposal, ackFixture.metas[0].ShardInfo
		w.n.run(first)
		second := w.n.run(w.n.next(false)).(*block.MetaBlockV3)
		third := w.n.run(w.n.next(false)).(*block.MetaBlockV3)
		ackFixture.metas = []*block.MetaBlockV3{first, second, third}
		ackFixture.rechain(t)
		ackProof := sp223Evidence(t, ackFixture.w)
		ackBlock := w.n.next(false)
		require.NoError(t, w.n.begin(ackBlock))
		ackHost, e := NewConvergenceHost(ArgsConvergenceHost{Accounts: w.n.faults, Records: w.o.codec, Reader: ackFixture.reader, Block: w.n.imp, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
		require.NoError(t, e)
		r.reader = ackHost
		for _, replay := range []bool{false, true} {
			phase := "completion"
			if replay {
				phase = "completion-replay"
			}
			m.state(w.n.store, fmt.Sprintf("%s/leg-%d", phase, id), "emergencyReplication.acknowledge", core.MetachainShardId, replay, func() error {
				res, e := r.acknowledge(subject, uint32(id), ackProof, 100)
				m.gas("callback-completion", 100, res.Remaining)
				m.proof("canonical-emergency-acknowledgement", ackProof)
				require.Equal(t, !replay, res.Applied)
				require.Equal(t, id == 2, res.Terminal)
				return e
			})
		}
		w.n.commit(ackBlock)
		m.checkpoint(w.n.store, fmt.Sprintf("completion-committed/leg-%d", id), core.MetachainShardId)
	}
}

// Actual S11/S12 finality consumers, separate from carrier price classes.
// The existing labelled competent roster and original-resource fixture lets
// the real writer stage both native records. The measure excludes any claim
// that the artificial tariff or original identity is a real payment.
func s11Holder(t *testing.T, class HolderDecisionClass) {
	m := s11Measure{t, "HolderFinality/" + string(class), "synthetic-original-and-success"}
	c := newClaudeHolderWorld(t, 0, true)
	req, view, ctx := c.prepare(class, c.w.holder)
	original := claudeHolderSyntheticOriginal(c)
	var draft *holderNativeSuccessDraft
	m.state(c.n.store, "original-stage-and-success", "HolderNativeWriter.StageOwnedNativeDecision+completeHolderSuccess", 0, false, func() error {
		var e error
		m.proof("holder-certificate", req.Certificate)
		draft, e = c.stageAndComplete(req, original, func(g uint64) error { m.gas("stage-charge-request-not-payment", g, 0); return nil })
		return e
	})
	require.NotNil(t, draft)
	require.Len(t, draft.items, 2)
	pk, e := c.codec.profileKey(req.Holder)
	require.NoError(t, e)
	profile := c.retain(pk)
	decision := c.retain(view.Key)
	c.success.read = NativeHolderSuccessRead{DecisionEnvelope: bytes.Clone(decision), Association: bytes.Clone(draft.value)}
	b := c.promoting(ctx)
	m.checkpoint(c.n.store, "origin-and-carrying-committed", 0)
	m.state(c.n.store, "finalization", "FinalityImport.BeginBlock (profile+decision)", 0, false, func() error { ctx = c.open(b); return nil })
	defer func() {
		if ctx != nil {
			c.clock.End(ctx)
		}
	}()
	for i, key := range [][]byte{pk, view.Key} {
		raw, digest, e := c.n.imp.Final(key)
		require.NoError(t, e)
		require.Equal(t, c.history.retained[string(key)].commitment, digest)
		require.Equal(t, [][]byte{profile, decision}[i], raw)
	}
	require.Equal(t, 2, c.history.verifiedPromotions)
	require.Equal(t, 2, c.success.proms)
	t.Logf("S11_WORKSET\t%s\tprofile=%d\tdecision=%d\tassociation=%d\titems=%d", class, len(profile), len(decision), len(draft.value), len(draft.items))
	if s11GeometryFor(t).resources != nil {
		c.clock.End(ctx)
		ctx = nil
		m.persist(c.n.store, "promotion-committed", 0, func() error { c.n.commit(b); return nil })
	}
}

func s11RegistrySettlement(t *testing.T) {
	m := s11Measure{t, RegistryDeltaCarrierClass, "native-pending-settlement"}
	const token = "TOKEN-abcdef"
	price := sp238ERegistryDeltaPriced
	meta := sp238ERegistryWith(t, price)
	require.NoError(t, meta.registration.RegisterToken(sp279Creator(token, sp279Total(price, 3))))
	_, outputs, e := meta.boundary.Commit()
	require.NoError(t, e)
	w := newRegistrySettlementWorld(t, true)
	b, in := w.delivery(token, sp279Deltas(t, outputs[0])[0], false)
	w.beginRegistry(b)
	out := m.run(w.store, "destination-stage", "ShardRegistry.DeltaFunction with registrySettlement", 0, false, func() (*vmcommon.VMOutput, error) {
		v, e := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
		if e == nil && v != nil {
			m.gas("destination-input-output", in.GasProvided, v.GasRemaining)
		}
		return v, e
	})
	require.Empty(t, out.ReturnData)
	require.Equal(t, price.Success+price.Completion, out.GasRemaining)
	w.status(token, true, false)
	pending := w.value("pending", registryFinalKey([]byte(token)))
	require.NotEmpty(t, pending)
	w.commitRegistry(b)
	m.checkpoint(w.store, "pending-stage-committed", 0)
	w.restart()
	paid := m.run(meta.store, "redrive", "CarrierFunding.RedriveRegistryDelta", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		v := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
		left, e := meta.funding.RedriveRegistryDelta(v, []byte(token), 0, 0, 3, price.Source+sp279Leg(price))
		require.Zero(t, left)
		m.gas("source-reservation", price.Source+sp279Leg(price), left)
		return v, e
	})
	before, retry := w.delivery(token, sp279Deltas(t, paid)[0], false)
	w.beginRegistry(before)
	duplicate := m.run(w.store, "pending-redrive", "ShardRegistry.DeltaFunction with registrySettlement", 0, true, func() (*vmcommon.VMOutput, error) {
		v, e := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, retry)
		if e == nil && v != nil {
			m.gas("destination-input-output", retry.GasProvided, v.GasRemaining)
		}
		return v, e
	})
	require.Equal(t, out, duplicate)
	require.Equal(t, pending, w.value("pending", registryFinalKey([]byte(token))))
	w.commitRegistry(before)
	h := w.next(true)
	w.beginRegistry(h)
	w.status(token, true, false)
	w.commitRegistry(h)
	ref := w.meta([]data.HeaderHandler{h}, []data.HeaderHandler{b})
	for _, r := range [][]byte{ref, w.meta(nil, nil)} {
		step := w.next(false, r)
		w.beginRegistry(step)
		w.status(token, true, false)
		w.commitRegistry(step)
	}
	promoting := w.next(false, w.meta(nil, nil))
	m.state(w.store, "destination-finalization", "FinalityImport.BeginBlock (registrySettlement)", 0, false, func() error { w.beginRegistry(promoting); return nil })
	w.status(token, true, true)
	require.Empty(t, w.value("pending", registryFinalKey([]byte(token))))
	w.commitRegistry(promoting)
	m.checkpoint(w.store, "promotion-committed", 0)
	w.restart()
	settled, retry := w.delivery(token, sp279Deltas(t, paid)[0], false)
	w.beginRegistry(settled)
	ack := m.run(w.store, "settled-redrive", "ShardRegistry.DeltaFunction with registrySettlement", 0, true, func() (*vmcommon.VMOutput, error) {
		v, e := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, retry)
		if e == nil && v != nil {
			m.gas("destination-input-output", retry.GasProvided, v.GasRemaining)
		}
		return v, e
	})
	require.Equal(t, [][]byte{[]byte(token), make([]byte, 8)}, ack.ReturnData)
	require.Equal(t, price.Success+price.Completion, ack.GasRemaining)
	w.commitRegistry(settled)
	m.state(meta.store, "completion", "CarrierFunding.AcknowledgeRegistryDelta", core.MetachainShardId, false, func() error {
		callback := sp279Callback(token, 0, 0, ack.GasRemaining)
		callback.Arguments = append(callback.Arguments[:1], ack.ReturnData...)
		_, res, e := meta.funding.AcknowledgeRegistryDelta(callback, 3)
		m.gas("callback-completion", callback.GasProvided, res.Remaining)
		require.True(t, res.Applied)
		require.Equal(t, price.Completion, res.Completion)
		return e
	})
	m.persist(meta.store, "redrive-completion-batch", core.MetachainShardId, nil)
}

func TestQualDefectsS11CarrierMeasurements(t *testing.T) {
	s11RunCarriers(t, false)
}

func s11RunCarriers(t *testing.T, resources bool) {
	classes := []struct {
		name string
		run  func(*testing.T)
	}{
		{RegistryDeltaCarrierClass, s11Registry}, {AdminEffectCarrierClass, s11Admin},
		{LifecycleSealCarrierClass, s11Seal}, {emergencyHeadCarrierClass, s11Emergency},
		{RegistryDeltaCarrierClass + "/native-settlement", s11RegistrySettlement},
		{"HolderFinality/eligibility", func(t *testing.T) { s11Holder(t, HolderEligibilityDecision) }}, {"HolderFinality/financial-crime", func(t *testing.T) { s11Holder(t, HolderFinancialCrimeDecision) }},
		{BootstrapStateCarrierClass, s11Bootstrap}, {ActivationStateCarrierClass, s11Activation},
		{SetupPhaseCarrierClass + "/burn-and-retire", func(t *testing.T) { s11Setup(t, "burn-and-retire") }},
		{SetupPhaseCarrierClass + "/preserve-and-close", func(t *testing.T) { s11Setup(t, "preserve-and-close") }},
	}
	for _, balanced := range []bool{false, true} {
		for _, c := range classes {
			t.Run(fmt.Sprintf("%s/balanced=%t", c.name, balanced), func(t *testing.T) {
				geom := &s11Geometry{balanced: balanced}
				if resources {
					geom.resources = &s11Resources{backings: make(map[*testscommon.MemDbMock]struct{})}
				}
				s11Geometries.Store(t, geom)
				defer s11Geometries.Delete(t)
				c.run(t)
				require.GreaterOrEqual(t, geom.builds, 4, "native mode was used by all source and shard fixtures")
				t.Logf("S11_GEOMETRY\t%s\t%t\t%d", c.name, balanced, geom.builds)
			})
		}
	}
}
