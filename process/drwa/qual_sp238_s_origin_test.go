package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// SYNTHETIC prices of the two carrier classes of the setup half, for tests
// only (owner decision entry 59-A: "Keep provisional prices exclusively in
// synthetic tests and the generated localnet configuration").
var sp238SPrices = map[string]CarrierPrice{
	SetupPhaseCarrierClass:    {Source: 100, Destination: 40, Success: 7, Refund: 9, Completion: 30},
	LifecycleSealCarrierClass: {Source: 100, Destination: 40, Success: 7, Refund: 9, Completion: 30},
}

// sp238SSetupMeta is the metachain of the setup half with the production
// convergence host (the canonical result reader of SP2-22 behind it), the
// seal origin as owner of the setup family, the carrier funding owner, the
// setup origin and Lane H's presenter of acknowledgements. The token is
// Active with the lifecycle record SETUP and a real CEB with every dependency.
type sp238SSetupMeta struct {
	t         *testing.T
	meta      *sp223World
	ceb       *sp238CEB
	gate      *LifecycleSealOrigin
	funding   *CarrierFunding
	host      *ConvergenceHost
	origin    *SetupOrigin
	presenter *PhaseAcknowledgements
	records   *convergenceRecords
	// Optional native registry deliveries for a joined reader qualification.
	registryDeltas []vmcommon.OutputTransfer
	// The C2-J admin case binds role history before the native first member
	// delta, so later role effects cannot backfill an absent index.
	nativeRoleHistory bool
	nativeAdmin       *x55C2JNativeAdmin
}

func sp238SSetupMetaNew(t *testing.T, plan string) *sp238SSetupMeta {
	t.Helper()
	return sp238SSetupMetaWithCEB(t, sp238SCEB(t, plan, qualContainmentAddress))
}

func sp238SSetupMetaWithCEB(t *testing.T, ceb *sp238CEB) *sp238SSetupMeta {
	t.Helper()
	w := &sp238SSetupMeta{t: t, meta: sp223New(t, sp223Ample()), ceb: ceb}
	store := w.meta.store
	gate := sp238Gate(t, store)
	w.ceb.install(t, gate, -1)
	qualRecordPut(t, store, sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "SETUP"))
	_, err := store.Commit()
	require.NoError(t, err)
	w.build(gate, store)
	return w
}

func (w *sp238SSetupMeta) token() []byte { return w.ceb.body.token }

// build creates the metachain owners over the world's committed store.
func (w *sp238SSetupMeta) build(gate *LocalDependencyGate, store state.AccountsAdapter) {
	t := w.t
	t.Helper()
	m, h := &marshal.GogoProtoMarshalizer{}, w.meta.hasher
	require.Equal(t, sp226Hash([]byte("x")), h.Compute("x"), "the world's hasher is the vectors'")
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(sp238SPrices)})
	require.NoError(t, err)
	w.funding, err = NewCarrierFunding(ArgsCarrierFunding{Accounts: store, Marshaller: m, Hasher: h, Block: w.meta.block,
		Prices: prices, Limits: w.meta.limits, RecordBytes: 4096})
	require.NoError(t, err)
	w.gate, err = NewLifecycleSealOrigin(ArgsLifecycleSealOrigin{Accounts: store, Marshaller: m, Hasher: h, Funding: w.funding,
		Shards: 3, RecordBytes: 4096, Dependencies: gate})
	require.NoError(t, err)
	codec, err := newRegistrationRecords(store, m, h, 4096)
	require.NoError(t, err)
	w.host, err = NewConvergenceHost(ArgsConvergenceHost{Accounts: store, Records: codec, Reader: w.meta.reader, Block: w.meta.block,
		Limits: w.meta.limits, EvidenceBytes: 1 << 20, Owners: map[string]ConvergenceFamilyOwner{ConvergenceFamilySetup: w.gate}})
	require.NoError(t, err)
	w.origin, err = NewSetupOrigin(ArgsSetupOrigin{Seal: w.gate, Funding: w.funding, Host: w.host, AmountBytes: 32})
	require.NoError(t, err)
	require.False(t, w.origin.IsInterfaceNil())
	w.presenter, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: store, Marshaller: m, Hasher: h, RecordBytes: 4096, Shards: 3, Host: w.host})
	require.NoError(t, err)
	for _, phase := range []string{"SETUP_READY_ACK", "SETUP_SEALED", "DRWAQuiescenceAck"} {
		source, check, e := w.origin.Phase(phase)
		require.NoError(t, e)
		require.NotNil(t, check, "no shard is credited in a setup phase on its acknowledgement item alone")
		require.NoError(t, w.presenter.SetPhase(ConvergenceFamilySetup, phase, source, check))
	}
	boundary, err := NewRollbackContainment(store)
	require.NoError(t, err)
	w.records, err = newConvergenceRecords(store, boundary, m, h, 4096, 3, w.host)
	require.NoError(t, err)
}

func (w *sp238SSetupMeta) state() ([]byte, int) { return qualSP224State(w.t, w.meta.store) }

// refused requires an error from a metachain operation; the carrying call's
// journal, reverted as the native processor reverts it, holds nothing of it.
func (w *sp238SSetupMeta) refused(label string, run func() error) {
	w.t.Helper()
	root, journal := w.state()
	require.Error(w.t, run(), label)
	// No revert by the caller: a refused operation of the setup origin has
	// written nothing (until DEFECTS 37's correction this helper returned the
	// journal first, which hid a phase created before its funding refused).
	after, journalAfter := w.state()
	require.Equal(w.t, journal, journalAfter, "%s: no journal entry", label)
	require.Equal(w.t, root, after, label)
}

// open opens a phase and returns the three emitted calls.
func (w *sp238SSetupMeta) open(phase string) []vmcommon.OutputTransfer {
	w.t.Helper()
	output := &vmcommon.VMOutput{}
	left, err := w.origin.OpenPhase(output, w.token(), phase, 1000)
	require.NoError(w.t, err)
	transfers := sp232Transfers(output)
	require.Len(w.t, transfers, 3)
	// The whole fan-out is paid before anything is emitted: the source entry
	// and what each leg's carrier is given.
	require.Equal(w.t, uint64(1000)-100-3*transfers[0].GasLimit, left)
	require.NotZero(w.t, transfers[0].GasLimit)
	for shard, transfer := range transfers {
		require.Equal(w.t, transfers[0].GasLimit, transfer.GasLimit)
		require.Equal(w.t, vmData.AsynchronousCall, transfer.CallType)
		require.Equal(w.t, core.ESDTSCAddress, transfer.SenderAddress)
		require.Contains(w.t, output.OutputAccounts, string(registryDeltaSystemAddress(uint32(shard))))
	}
	return transfers
}

// sp238SSetupShard is one execution shard with its own state, on which the
// product's shard owners ran the delivered calls, committed in an executed
// header that a later header carries and the metachain made final.
type sp238SSetupShard struct {
	*sp238ShardAck
	node      *sp238SNode
	effects   *OpenEffects
	outputs   []*vmcommon.VMOutput
	roleIndex *SetupRoleInventory
	registry  *ShardRegistry
	// Retained native root before the first registry delivery on this shard.
	genesisRoot []byte
}

// shard builds shard id holding the activation replica; run delivers calls to
// the shard's owners before the shard's block is made.
func (w *sp238SSetupMeta) shard(id uint32, nonce uint64, run func(s *sp238SSetupShard)) *sp238SSetupShard {
	t := w.t
	t.Helper()
	f := newCanonicalTestFixture(t, id, core.MetachainShardId)
	store := f.s.qualNativeStore
	genesisRoot, err := store.RootHash()
	require.NoError(t, err)
	var roleIndex *SetupRoleInventory
	var nativeRegistry *ShardRegistry
	if w.registryDeltas == nil {
		sp238Plant(t, store, shardMemberKey(w.token()), []byte{1})
	} else {
		registry, err := NewShardRegistry(store, id)
		require.NoError(t, err)
		nativeRegistry = registry
		if w.nativeRoleHistory {
			roleIndex, err = NewSetupRoleInventory(ArgsOpenEffects{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{},
				Hasher: w.meta.hasher, RecordBytes: 4096})
			require.NoError(t, err)
			require.NoError(t, registry.SetSetupRoleInventory(roleIndex))
		}
		require.NoError(t, registry.BeginExecution())
		delta := sp232Input(t, registryDeltaSystemAddress(id), w.registryDeltas[id], "registry delivery")
		out, err := registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, delta)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, out.ReturnCode)
		_, err = store.Commit()
		require.NoError(t, err)
		require.NoError(t, registry.Committed())
	}
	n := &sp238SNode{t: t, shard: id, store: store, gate: sp238Gate(t, store)}
	// The Activation replica's bytes are Lane H's replication's; any record of
	// the stored form serves the shard's reader here.
	activation := qualRecordFrame(w.token(), sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness")))
	if w.registryDeltas == nil {
		sp238SActivationReplica(t, store, n.gate, w.ceb, activation)
	} else {
		// The activation replica remains the existing isolated fixture input.
		// Do not plant membership over the native registry writer.
		qualRecordPut(t, store, append([]byte(registrationActivationPrefix), w.token()...), activation)
		qualRecordPut(t, store, sp238SLifecycleKey(string(w.token())), sp238SLifecycle(string(w.token()), w.ceb.body.epoch, "SETUP"))
		w.ceb.install(t, n.gate, -1)
	}
	n.coord = sp238SCoordinator(t, id)
	n.hook, _ = qualT42Hook(t, store, id, true)
	n.context, _ = qualT42Install(t, n.hook, id, 1)
	codec := sp238SCodec(t, store)
	s := &sp238SSetupShard{node: n, effects: sp238SEffects2(t, store), roleIndex: roleIndex, registry: nativeRegistry,
		genesisRoot: bytes.Clone(genesisRoot)}
	run(s)
	var root []byte
	if resource := s11GeometryFor(t); resource != nil && resource.resources != nil && resource.setupCommit != nil {
		resource.setupCommit(store, id, func() error {
			var err error
			root, err = store.Commit()
			return err
		})
	} else {
		var err error
		root, err = store.Commit()
		require.NoError(t, err)
	}
	executed := &block.HeaderV3{Nonce: nonce, Round: 21, Epoch: 3, ShardID: id, ChainID: []byte("unit-chain")}
	f.w.Account.ExecutedHeader = f.encode(t, executed)
	origin := f.hash(f.w.Account.ExecutedHeader)
	carrying := &block.HeaderV3{Nonce: 15, Round: 25, Epoch: 4, ShardID: id, ChainID: []byte("unit-chain"),
		ExecutionResults: []*block.ExecutionResult{{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: origin, HeaderNonce: nonce, HeaderRound: 21, HeaderEpoch: 3, RootHash: root}}}}
	f.w.Account.Header = f.encode(t, carrying)
	f.w.HeaderProof = f.proof(t, carrying, f.w.Account.Header)
	f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
	f.metas[0].ShardInfo[0].HeaderHash, f.metas[0].ShardInfo[0].Nonce = origin, nonce
	f.rechain(t)
	s.sp238ShardAck = &sp238ShardAck{f: f, shard: id, origin: origin, codec: codec}
	return s
}

// setup is the shard's setup owner as a product node builds it, plus the
// accumulator as quiescence source when asked (no factory installs it yet).
func (s *sp238SSetupShard) setup(withSource bool) *SetupShard {
	n := s.node
	setup, err := NewSetupShard(ArgsSetupShard{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: sp238SCodec(n.t, n.store).hasher,
		Coordinator: n.coord, RecordBytes: 4096, AmountBytes: 32, Dependencies: n.gate, Effects: s.effects})
	require.NoError(n.t, err)
	require.NoError(n.t, setup.SetHeaderTimeSource(n.hook))
	if withSource {
		require.NoError(n.t, setup.SetQuiescenceSource(s.effects))
	}
	return setup
}

// deliver runs one emitted call on the shard as the native processor enters it.
func (s *sp238SSetupShard) deliver(function vmcommon.BuiltinFunction, transfer vmcommon.OutputTransfer) {
	s.node.t.Helper()
	output, err := function.ProcessBuiltinFunction(nil, nil, sp232Input(s.node.t, registryDeltaSystemAddress(s.node.shard), transfer, "setup call hash"))
	require.NoError(s.node.t, err)
	s.outputs = append(s.outputs, output)
}

// sealOwner is the shard's seal owner as a product node builds it: with the
// shard's setup owner as its source.
func (s *sp238SSetupShard) sealOwner(setup *SetupShard) *LifecycleSeal {
	n := s.node
	owner, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: sp238SCodec(n.t, n.store).hasher,
		Shard: n.shard, Shards: 3, RecordBytes: 4096, Dependencies: n.gate})
	require.NoError(n.t, err)
	require.NoError(n.t, owner.SetSetupReadiness(setup))
	return owner
}

// sealStateKey is the key of a shard's seal state item of the world's token.
func (w *sp238SSetupMeta) sealStateKey() []byte {
	return append([]byte("E"+"LRONDDRWA@setupSealState@"), qualRecordFrame(w.token())...)
}

// sealRecords are the SupplyState and PositionTrackingState the shard holds,
// read from its store (empty for a record it does not hold).
func (w *sp238SSetupMeta) sealRecords(s *sp238SSetupShard) (supply, positions []byte) {
	token := string(w.token())
	return s.node.value(sp238SOuterKey(supplyStatePrefix, token)), s.node.value(sp238SOuterKey(positionTrackingPrefix, token))
}

// sealExtra is what a presentation of the shard's seal acknowledgement
// carries: the evidence of the shard's seal state item and the two records
// the item commits.
func (w *sp238SSetupMeta) sealExtra(s *sp238SSetupShard) [][]byte {
	supply, positions := w.sealRecords(s)
	return [][]byte{s.evidence(w.t, w.sealStateKey()), supply, positions}
}

func (w *sp238SSetupMeta) present(phase string, s *sp238SSetupShard, key []byte, extra [][]byte) error {
	w.meta.block.hash, w.meta.block.header = s.f.bHash, s.f.w.Consumer
	return w.presenter.Acknowledge(ConvergenceFamilySetup, phase, w.token(), s.shard, s.origin, s.evidence(w.t, key), extra)
}

func (w *sp238SSetupMeta) credited(t convergenceTransition) int {
	w.t.Helper()
	_, progress, err := w.records.observe(t)
	require.NoError(w.t, err)
	count := 0
	for _, entry := range progress.acks {
		if len(entry) != 0 {
			count++
		}
	}
	return count
}

func sp238SItemKey(prefix string, binding []byte) []byte {
	return append([]byte(prefix), sp226Hash(binding)...)
}

// The readiness phase end to end on the metachain: opened and funded, the
// three calls delivered to the product's shard owner on three shards, each
// call's native callback applied to its leg, and each shard credited only by
// its two items read as canonically final in one executed header, the second
// being exactly the commitment the metachain derives from the CEB. Then the
// same for quiescence behind the seal.
func TestQualSP238SSetupPhasesOpenedFundedAndCredited(t *testing.T) {
	for _, specimen := range []struct {
		plan    string
		maximal bool
	}{
		{"burn-and-retire", false}, {"preserve-and-close", false},
		{"burn-and-retire", true}, {"preserve-and-close", true},
	} {
		plan, maximal := specimen.plan, specimen.maximal
		name := plan
		if maximal {
			name += "-D152"
		}
		t.Run(name, func(t *testing.T) {
			ceb := sp238SCEB(t, plan, qualContainmentAddress)
			if maximal {
				ceb = f1ProfileMaximumCEB(t, ceb)
			}
			w := sp238SSetupMetaWithCEB(t, ceb)
			token := []byte(sp238SToken)
			ready := sp238SReady(t, w.ceb)
			tr, err := w.origin.transition(token, "SETUP_READY_ACK")
			require.NoError(t, err)
			_, encoded, err := w.records.encode(tr)
			require.NoError(t, err)
			require.Equal(t, ready, encoded, "the metachain's instance is the independently framed binding")

			// Before the phase is opened nothing can be redriven or answered.
			w.refused("redrive before the phase is opened", func() error {
				_, e := w.origin.Redrive(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK", 0, 1000)
				return e
			})
			transfers := w.open("SETUP_READY_ACK")
			// The retained destination work last (DEFECTS 80; format only).
			want := "DRWASetupPhase@" + hexEncode(token) + "@0000000000000001@" + hexEncode([]byte("SETUP_READY_ACK")) + "@" + hexEncode(ready) +
				"@" + hexEncode(binary.BigEndian.AppendUint64(nil, sp238SPrices[SetupPhaseCarrierClass].Destination))
			for _, transfer := range transfers {
				require.Equal(t, want, string(transfer.Data))
			}
			_, err = w.meta.store.Commit()
			require.NoError(t, err)
			w.refused("the phase opened a second time", func() error {
				_, e := w.origin.OpenPhase(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK", 1000)
				return e
			})
			w.refused("quiescence before the seal", func() error {
				_, e := w.origin.OpenPhase(&vmcommon.VMOutput{}, token, "DRWAQuiescenceAck", 1000)
				return e
			})
			w.refused("the seal's phase is not opened here", func() error {
				_, e := w.origin.OpenPhase(&vmcommon.VMOutput{}, token, "SETUP_SEALED", 1000)
				return e
			})
			w.refused("too little gas for the redrive", func() error {
				_, e := w.origin.Redrive(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK", 0, 1)
				return e
			})

			var shards []*sp238SSetupShard
			for id := uint32(0); id < 3; id++ {
				shards = append(shards, w.shard(id, 9, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), transfers[id]) }))
			}
			ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, ready), sp238SItemKey(setupReadinessStatePrefix, ready)

			// The native callback of each call: one outcome per leg.
			for _, s := range shards {
				outcome, result, e := w.origin.Outcome(sp237Callback(s.shard, s.outputs[0]))
				require.NoError(t, e)
				require.Equal(t, SetupPhaseOutcome{Shard: s.shard, TokenID: token, Epoch: 1, Phase: "SETUP_READY_ACK"}, *outcome)
				require.True(t, result.Applied)
				require.Equal(t, s.shard == 2, result.Terminal)
				require.Equal(t, uint64(30), result.Completion)
				_, result, e = w.origin.Outcome(sp237Callback(s.shard, s.outputs[0]))
				require.NoError(t, e)
				require.False(t, result.Applied, "a leg has one outcome")
			}
			_, err = w.meta.store.Commit()
			require.NoError(t, err)
			require.Zero(t, w.credited(tr), "an outcome is no acknowledgement")

			// Presentation: neither item alone, and only the exact commitment.
			first := shards[0]
			for label, extra := range map[string][][]byte{
				"no second item":                   nil,
				"an empty evidence":                {nil},
				"two values":                       {first.evidence(t, stateKey), first.evidence(t, stateKey)},
				"the acknowledgement item twice":   {first.evidence(t, ackKey)},
				"the second item of another shard": {shards[1].evidence(t, stateKey)},
			} {
				w.refused(label, func() error { return f1ProfileSetupPresentation(w, "SETUP_READY_ACK", first, ackKey, extra) })
			}
			w.refused("the second item offered as the acknowledgement", func() error {
				return f1ProfileSetupPresentation(w, "SETUP_READY_ACK", first, stateKey, [][]byte{first.evidence(t, stateKey)})
			})
			w.refused("the readiness items offered for the seal's phase", func() error {
				return f1ProfileSetupPresentation(w, "SETUP_SEALED", first, ackKey, nil)
			})
			// A shard whose commitment is not the one the CEB gives it (here:
			// a position record where the plan has none, or none where it has
			// one, committed to as the shard's state).
			altered := w.shard(1, 11, func(s *sp238SSetupShard) {
				s.deliver(s.setup(false).Function(), transfers[1])
				positions := sp238SPositionRecord(w.ceb)
				if plan == "preserve-and-close" {
					positions = nil
				}
				var supply []byte
				if w.ceb.body.supplyOriginShard == 1 {
					supply = sp238SSupplyRecord(w.ceb)
				}
				value := sp226Hash(qualRecordFrame(ready, []byte{0, 0, 0, 1}, sp238SHashOrNone(supply), sp238SHashOrNone(positions), w.ceb.commitment(t)))
				sp238Plant(t, s.node.store, stateKey, value)
			})
			w.refused("a commitment to another state than the CEB gives", func() error {
				return f1ProfileSetupPresentation(w, "SETUP_READY_ACK", altered, ackKey, [][]byte{altered.evidence(t, stateKey)})
			})
			require.Zero(t, w.credited(tr))

			for i, s := range shards {
				require.NoError(t, f1ProfileSetupPresentation(w, "SETUP_READY_ACK", s, ackKey, [][]byte{s.evidence(t, stateKey)}), "shard %d", s.shard)
				require.Equal(t, i+1, w.credited(tr))
				// The shard's entry in the phase record binds its second item
				// (and so the completed commitment does): the hash of the
				// acknowledgement, then of that with the item's value.
				var supply, positions []byte
				if s.shard == w.ceb.body.supplyOriginShard {
					supply = sp238SSupplyRecord(w.ceb)
				}
				if plan == "preserve-and-close" {
					positions = sp238SPositionRecord(w.ceb)
				}
				shardID := []byte{0, 0, 0, byte(s.shard)}
				item := sp226Hash(qualRecordFrame(ready, shardID, sp238SHashOrNone(supply), sp238SHashOrNone(positions), w.ceb.commitment(t)))
				_, progress, e := w.records.observe(tr)
				require.NoError(t, e)
				require.Equal(t, sp226Hash(qualRecordFrame(sp226Hash(qualRecordFrame(ready, shardID, s.origin)), item)), progress.acks[s.shard],
					"shard %d entry", s.shard)
				root, _ := w.state()
				require.NoError(t, f1ProfileSetupPresentation(w, "SETUP_READY_ACK", s, ackKey, [][]byte{s.evidence(t, stateKey)}), "the same presentation again")
				after, _ := w.state()
				require.Equal(t, root, after)
			}
			_, err = w.meta.store.Commit()
			require.NoError(t, err)

			// Behind the seal: the metachain holds SETUP_SEALED (the transition
			// itself is the lifecycle owner's; planted here), every shard
			// applied the seal, and quiescence is opened, produced over each
			// shard's real accumulator, and credited.
			qualRecordPut(t, w.meta.store, sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"))
			_, err = w.meta.store.Commit()
			require.NoError(t, err)
			w.refused("readiness is not redriven behind the seal", func() error {
				_, e := w.origin.Redrive(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK", 0, 1000)
				return e
			})
			_, _, err = w.origin.Outcome(sp237Callback(0, shards[0].outputs[0]))
			require.Error(t, err, "a readiness callback behind the seal finds no leg")
			quiescent := sp238SBinding(w.ceb, "DRWAQuiescenceAck", "SETUP_SEALED", "SETUP_SEALED", w.ceb.commitment(t))
			calls := w.open("DRWAQuiescenceAck")
			_, err = w.meta.store.Commit()
			require.NoError(t, err)
			qtr, err := w.origin.transition(token, "DRWAQuiescenceAck")
			require.NoError(t, err)
			qAck, qState := sp238SItemKey(convergenceAckPrefix, quiescent), sp238SItemKey(setupQuiescenceStatePrefix, quiescent)
			for id := uint32(0); id < 3; id++ {
				s := w.shard(id, 13, func(s *sp238SSetupShard) {
					function := s.setup(true).Function()
					s.deliver(function, transfers[id])
					require.Equal(t, quiescent, sp238SSeal(t, s.node, w.ceb))
					s.deliver(function, calls[id])
				})
				require.Equal(t, [][]byte{[]byte("DRWASetupPhase"), token, {0, 0, 0, 0, 0, 0, 0, 1}, []byte("DRWAQuiescenceAck")}, s.outputs[1].ReturnData)
				w.refused("the quiescence items offered for readiness", func() error {
					return f1ProfileSetupPresentation(w, "SETUP_READY_ACK", s, qAck, [][]byte{s.evidence(t, qState)})
				})
				w.refused("quiescence without its commitment", func() error { return f1ProfileSetupPresentation(w, "DRWAQuiescenceAck", s, qAck, nil) })
				require.NoError(t, f1ProfileSetupPresentation(w, "DRWAQuiescenceAck", s, qAck, [][]byte{s.evidence(t, qState)}))
				_, result, e := w.origin.Outcome(sp237Callback(id, s.outputs[1]))
				require.NoError(t, e)
				require.True(t, result.Applied)
			}
			require.Equal(t, 3, w.credited(qtr))
		})
	}
}

// The callback of a setup phase call is told from every other callback of
// the contract and from every altered form of itself; and each of the other
// owners' parsers refuses it.
func TestQualSP238SSetupPhaseCallbackForms(t *testing.T) {
	w := sp238SSetupMetaNew(t, "burn-and-retire")
	token := []byte(sp238SToken)
	w.open("SETUP_READY_ACK")
	good := func() *vmcommon.ContractCallInput {
		return sp237Callback(1, &vmcommon.VMOutput{GasRemaining: 500,
			ReturnData: [][]byte{[]byte("DRWASetupPhase"), token, {0, 0, 0, 0, 0, 0, 0, 1}, []byte("SETUP_READY_ACK")}})
	}
	for label, alter := range map[string]func(*vmcommon.ContractCallInput){
		"the registry delta's form":  func(i *vmcommon.ContractCallInput) { i.Arguments = [][]byte{{0}, token, {0, 0, 0, 0, 0, 0, 0, 1}} },
		"the seal's form":            func(i *vmcommon.ContractCallInput) { i.Arguments[1] = []byte("DRWALifecycleSeal") },
		"the bootstrap state's form": func(i *vmcommon.ContractCallInput) { i.Arguments = [][]byte{{0}, []byte("DRWABootstrapState"), token} },
		"the seal's earlier form": func(i *vmcommon.ContractCallInput) {
			i.Arguments = [][]byte{{0}, token, {0, 0, 0, 0, 0, 0, 0, 1}, []byte("SETUP_READY_ACK")}
		},
		"a failed call":                  func(i *vmcommon.ContractCallInput) { i.Arguments[0] = []byte{byte(vmcommon.UserError)} },
		"another token":                  func(i *vmcommon.ContractCallInput) { i.Arguments[2] = []byte("OTHER-abcdef") },
		"what is no token":               func(i *vmcommon.ContractCallInput) { i.Arguments[2] = []byte("token") },
		"another epoch":                  func(i *vmcommon.ContractCallInput) { i.Arguments[3] = []byte{0, 0, 0, 0, 0, 0, 0, 2} },
		"an epoch of seven bytes":        func(i *vmcommon.ContractCallInput) { i.Arguments[3] = make([]byte, 7) },
		"a phase that is not open":       func(i *vmcommon.ContractCallInput) { i.Arguments[4] = []byte("DRWAQuiescenceAck") },
		"the seal's phase":               func(i *vmcommon.ContractCallInput) { i.Arguments[4] = []byte("SETUP_SEALED") },
		"a direct call":                  func(i *vmcommon.ContractCallInput) { i.CallType = vmData.DirectCall },
		"another function":               func(i *vmcommon.ContractCallInput) { i.Function = "callback" },
		"another recipient":              func(i *vmcommon.ContractCallInput) { i.RecipientAddr = bytes.Repeat([]byte{1}, 32) },
		"no value":                       func(i *vmcommon.ContractCallInput) { i.CallValue = nil },
		"a shard that is not configured": func(i *vmcommon.ContractCallInput) { i.CallerAddr = registryDeltaSystemAddress(3) },
		"a caller that is no system address": func(i *vmcommon.ContractCallInput) {
			i.CallerAddr = bytes.Repeat([]byte{1}, 32)
		},
		"a short caller":                    func(i *vmcommon.ContractCallInput) { i.CallerAddr = []byte{1} },
		"too little gas for the completion": func(i *vmcommon.ContractCallInput) { i.GasProvided = 1 },
	} {
		input := good()
		alter(input)
		w.refused(label, func() error { _, _, e := w.origin.Outcome(input); return e })
	}
	w.refused("no input", func() error { _, _, e := w.origin.Outcome(nil); return e })

	// The other owners' parsers refuse this form.
	_, err := ParseRegistryAcknowledgment(good(), 3)
	require.Error(t, err, "the registry delta's parser")
	_, _, err = w.gate.Outcome(good())
	require.Error(t, err, "the seal's parser")

	_, result, err := w.origin.Outcome(good())
	require.NoError(t, err)
	require.True(t, result.Applied)
	require.Equal(t, uint64(470), result.Remaining)
}

// Construction and the phase table of the origin; the redrive of one shard.
func TestQualSP238SSetupOriginConstructionAndRedrive(t *testing.T) {
	w := sp238SSetupMetaNew(t, "burn-and-retire")
	token := []byte(sp238SToken)
	other := sp238SSetupMetaNew(t, "burn-and-retire")
	otherFunding, err := NewCarrierFunding(w.funding.args)
	require.NoError(t, err)
	unboundArgs := w.host.args
	unboundArgs.Owners = nil
	unboundHost, err := NewConvergenceHost(unboundArgs)
	require.NoError(t, err)
	root, err := w.meta.store.RootHash()
	require.NoError(t, err)
	journal := w.meta.store.JournalLen()
	for label, alter := range map[string]func(*ArgsSetupOrigin){
		"no seal origin":                         func(a *ArgsSetupOrigin) { a.Seal = nil },
		"no funding":                             func(a *ArgsSetupOrigin) { a.Funding = nil },
		"no host":                                func(a *ArgsSetupOrigin) { a.Host = nil },
		"no amount bound":                        func(a *ArgsSetupOrigin) { a.AmountBytes = 0 },
		"funding of another store":               func(a *ArgsSetupOrigin) { a.Funding = other.funding },
		"separate funding owner of this store":   func(a *ArgsSetupOrigin) { a.Funding = otherFunding },
		"host of another store":                  func(a *ArgsSetupOrigin) { a.Host = other.host },
		"host without the installed setup owner": func(a *ArgsSetupOrigin) { a.Host = unboundHost },
	} {
		args := ArgsSetupOrigin{Seal: w.gate, Funding: w.funding, Host: w.host, AmountBytes: 32}
		alter(&args)
		_, err := NewSetupOrigin(args)
		require.Error(t, err, label)
	}
	_, err = NewSetupOrigin(w.origin.args)
	require.NoError(t, err)
	after, err := w.meta.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.meta.store.JournalLen())
	qualRecordPut(t, w.meta.store, []byte("uncommitted"), []byte{1})
	_, err = NewSetupOrigin(ArgsSetupOrigin{Seal: w.gate, Funding: w.funding, Host: w.host, AmountBytes: 32})
	require.Error(t, err, "over a store with uncommitted changes")
	_, err = w.meta.store.Commit()
	require.NoError(t, err)
	var none *SetupOrigin
	require.True(t, none.IsInterfaceNil())
	_, _, err = w.origin.Phase("OPEN")
	require.ErrorIs(t, err, ErrSetupOrigin)

	for label, run := range map[string]func() error{
		"no output": func() error { _, e := w.origin.OpenPhase(nil, token, "SETUP_READY_ACK", 1000); return e },
		"another token": func() error {
			_, e := w.origin.OpenPhase(&vmcommon.VMOutput{}, []byte("OTHER-abcdef"), "SETUP_READY_ACK", 1000)
			return e
		},
		"too little gas": func() error {
			_, e := w.origin.OpenPhase(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK", 100)
			return e
		},
		"an output with a missing account": func() error {
			_, e := w.origin.OpenPhase(&vmcommon.VMOutput{OutputAccounts: map[string]*vmcommon.OutputAccount{"x": nil}}, token, "SETUP_READY_ACK", 1000)
			return e
		},
		"an output whose transfer index is exhausted": func() error {
			_, e := w.origin.OpenPhase(&vmcommon.VMOutput{OutputAccounts: map[string]*vmcommon.OutputAccount{"x": {
				OutputTransfers: []vmcommon.OutputTransfer{{Index: ^uint32(0)}}}}}, token, "SETUP_READY_ACK", 1000)
			return e
		},
	} {
		w.refused(label, run)
	}
	// The metachain's own CEB incomplete: no phase is opened on it.
	dependency := append([]byte(currentLocalDependencyPrefix), qualRecordFrame(w.ceb.references[0].Kind, w.ceb.references[0].ID, w.ceb.references[0].Version)...)
	material := qualRegistryValue(t, w.meta.store, string(dependency))
	qualRecordPut(t, w.meta.store, dependency, nil)
	w.refused("a dependency missing on the metachain", func() error {
		_, e := w.origin.OpenPhase(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK", 1000)
		return e
	})
	qualRecordPut(t, w.meta.store, dependency, material)
	_, err = w.meta.store.Commit()
	require.NoError(t, err)

	// The calls are added after transfers already in the output.
	output := &vmcommon.VMOutput{OutputAccounts: map[string]*vmcommon.OutputAccount{"x": {OutputTransfers: []vmcommon.OutputTransfer{{Index: 4}}}}}
	_, err = w.origin.OpenPhase(output, token, "SETUP_READY_ACK", 1000)
	require.NoError(t, err)
	indices := map[uint32]bool{}
	for _, account := range output.OutputAccounts {
		for _, transfer := range account.OutputTransfers {
			require.False(t, indices[transfer.Index])
			indices[transfer.Index] = true
		}
	}
	require.Equal(t, map[uint32]bool{4: true, 5: true, 6: true, 7: true}, indices)

	// One shard's call again, at the retained price; a shard that answered
	// is not redriven.
	again := &vmcommon.VMOutput{}
	left, err := w.origin.Redrive(again, token, "SETUP_READY_ACK", 2, 1000)
	require.NoError(t, err)
	redriven := sp232Transfers(again)
	require.Len(t, redriven, 1)
	// The retained source work and one leg (CarrierFunding.Redrive).
	require.Equal(t, uint64(1000)-100-redriven[0].GasLimit, left)
	opened := output.OutputAccounts[string(registryDeltaSystemAddress(2))].OutputTransfers[0]
	require.Equal(t, opened.Data, redriven[0].Data, "the same call")
	require.Equal(t, opened.GasLimit, redriven[0].GasLimit, "at the retained price")
	require.Contains(t, again.OutputAccounts, string(registryDeltaSystemAddress(2)))
	w.refused("a shard the effect has no leg for", func() error {
		_, e := w.origin.Redrive(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK", 3, 1000)
		return e
	})
	_, _, err = w.origin.Outcome(sp237Callback(2, &vmcommon.VMOutput{GasRemaining: 500,
		ReturnData: [][]byte{[]byte("DRWASetupPhase"), token, {0, 0, 0, 0, 0, 0, 0, 1}, []byte("SETUP_READY_ACK")}}))
	require.NoError(t, err)
	w.refused("a shard that answered", func() error {
		_, e := w.origin.Redrive(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK", 2, 1000)
		return e
	})

	// The additional check at its own bounds.
	_, check, err := w.origin.Phase("SETUP_READY_ACK")
	require.NoError(t, err)
	ready := sp238SReady(t, w.ceb)
	items := func(key, evidence []byte) ([]byte, []byte, error) { return nil, nil, ErrSetupOrigin }
	verify := func(token, binding []byte, shard uint32, reader PhaseFinalItems) error {
		_, e := check.verifyPhaseAcknowledgement(token, binding, shard, nil, reader, [][]byte{{1}})
		return e
	}
	for label, e := range map[string]error{
		"no reader":                 verify(token, ready, 0, nil),
		"a shard not configured":    verify(token, ready, 3, items),
		"bytes that are no binding": verify(token, []byte{0xff}, 0, items),
		"another token":             verify([]byte("OTHER-abcdef"), ready, 0, items),
		"another phase's binding":   verify(token, sp238SBinding(w.ceb, "DRWAQuiescenceAck", "SETUP_SEALED", "SETUP_SEALED", w.ceb.commitment(t)), 0, items),
		"a binding of another CEB":  verify(token, sp238SBinding(sp238SCEB(t, "preserve-and-close", qualContainmentAddress), "SETUP_READY_ACK", "SETUP", "", w.ceb.commitment(t)), 0, items),
		"the item cannot be read":   verify(token, ready, 0, items),
	} {
		require.Error(t, e, label)
	}
}

// Every data read and every account load of opening a phase, of a redrive
// and of an outcome fails in turn: the operation is refused, and the carrying
// journal, reverted as the native processor reverts it, holds nothing of it.
func TestQualSP238SSetupOriginRefusesOnEveryStoreFault(t *testing.T) {
	token := []byte(sp238SToken)
	callback := func() *vmcommon.ContractCallInput {
		return sp237Callback(1, &vmcommon.VMOutput{GasRemaining: 500,
			ReturnData: [][]byte{[]byte("DRWASetupPhase"), token, {0, 0, 0, 0, 0, 0, 0, 1}, []byte("SETUP_READY_ACK")}})
	}
	for _, loads := range []bool{false, true} {
		w := sp238SSetupMetaNew(t, "preserve-and-close")
		store := w.meta.store
		native := store.AccountsAdapter
		fault := &sp238FaultStore{AccountsAdapter: native, failure: errors.New("selected store fault")}
		store.AccountsAdapter = &sp238SWritableFaultStore{fault}
		total := 0
		for _, operation := range []func() error{
			func() error {
				_, e := w.origin.OpenPhase(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK", 1000)
				return e
			},
			func() error {
				_, e := w.origin.Redrive(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK", 0, 1000)
				return e
			},
			func() error { _, _, e := w.origin.Outcome(callback()); return e },
		} {
			for at := 1; ; at++ {
				require.Less(t, at, 500)
				fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, at, 0
				if loads {
					fault.failRead, fault.failLoad = 0, at
				}
				root, journal := w.state()
				err := operation()
				if (loads && fault.loads < at) || (!loads && fault.reads < at) {
					require.NoError(t, err)
					break
				}
				require.Error(t, err, "fault %d", at)
				require.NoError(t, store.RevertToSnapshot(journal))
				// Round 57: the same position with a missing trie node.
				r57RerunMissing(t, fault, loads, at, operation, "setup origin")
				require.NoError(t, store.RevertToSnapshot(journal))
				after, _ := w.state()
				require.Equal(t, root, after, "fault %d", at)
				total++
			}
		}
		require.Greater(t, total, 10, "loads=%v", loads)
		store.AccountsAdapter = native
	}
}

// What the metachain's origin reads of a token's current CEB, and what it
// refuses there: the body must be the node's own item of exactly this token,
// epoch and hash, decode as a CEB, name this token and epoch, and give a
// supply-origin shard this network has. The acknowledgement check refuses a
// phase it has no condition for, a binding of another phase or token, a
// shard the network has not, and a family the initialization does not know.
// The seal's redrive refuses when the node cannot derive the seal's binding.
func TestQualSP238SOriginReadsOfTheCurrentCEB(t *testing.T) {
	w := sp238SSetupMetaNew(t, "burn-and-retire")
	token, store := w.token(), w.meta.store
	key := func(name []byte, epoch uint64) []byte {
		return append([]byte(currentLocalBodyPrefix), qualRecordFrame(name, binary.BigEndian.AppendUint64(nil, epoch))...)
	}
	view, err := w.origin.view(token, 1, w.ceb.hash)
	require.NoError(t, err)
	require.Equal(t, w.ceb.body.supplyOriginShard, view.supplyOriginShard)
	require.Equal(t, w.ceb.body.closurePlan, view.closurePlan)
	_, err = w.origin.view(token, 2, w.ceb.hash)
	require.ErrorIs(t, err, ErrSetupOrigin, "no body of that epoch")
	_, err = w.origin.view(token, 1, sp226Hash([]byte("another hash")))
	require.ErrorIs(t, err, ErrSetupOrigin, "a body of another hash")
	_, err = w.origin.view([]byte("OTHER-abcdef"), 1, w.ceb.hash)
	require.ErrorIs(t, err, ErrSetupOrigin, "no body of that token")

	coord := sp238SCoordinator(t, core.MetachainShardId)
	other := sp238NewCEB(t, "OTHER-abcdef", 1, "burn-and-retire", func(b *cebBody) {
		b.supplyOrigin, b.supplyOriginShard = bytes.Clone(qualContainmentAddress), coord.ComputeId(qualContainmentAddress)
	})
	far := sp238NewCEB(t, sp238SToken, 1, "burn-and-retire", func(b *cebBody) {
		b.supplyOrigin, b.supplyOriginShard = bytes.Clone(qualContainmentAddress), 3
	})
	later := sp238NewCEB(t, sp238SToken, 2, "burn-and-retire", func(b *cebBody) {
		b.supplyOrigin, b.supplyOriginShard = bytes.Clone(qualContainmentAddress), coord.ComputeId(qualContainmentAddress)
	})
	unknown := sp238NewCEB(t, sp238SToken, 1, "burn-and-retire", func(b *cebBody) {
		b.tokenType = 99
		b.supplyOrigin, b.supplyOriginShard = bytes.Clone(qualContainmentAddress), coord.ComputeId(qualContainmentAddress)
	})
	held := qualRegistryValue(t, store, string(key(token, 1)))
	require.Equal(t, w.ceb.raw, held, "the node's own body item")
	for label, raw := range map[string][]byte{
		"bytes that are no CEB":                     []byte("no body at all"),
		"the body of another token":                 other.raw,
		"a body of another epoch":                   later.raw,
		"a supply-origin shard the network has not": far.raw,
	} {
		qualRecordPut(t, store, key(token, 1), raw)
		_, err = w.origin.view(token, 1, sp226Hash(raw))
		require.Error(t, err, label)
	}
	// A family the initialization does not know: the body reads, the
	// acknowledgement check refuses it.
	qualRecordPut(t, store, key(token, 1), unknown.raw)
	_, err = w.origin.view(token, 1, unknown.hash)
	require.NoError(t, err)
	items := PhaseFinalItems(func([]byte, []byte) ([]byte, []byte, error) { return nil, nil, errors.New("not reached") })
	readiness := &setupPhaseOf{origin: w.origin, phase: "SETUP_READY_ACK"}
	binding := sp238SBinding(unknown, "SETUP_READY_ACK", "SETUP", "", unknown.commitment(t))
	_, err = readiness.verifyPhaseAcknowledgement(token, binding, 0, sp226Hash([]byte("header")), items, [][]byte{{1}})
	require.Error(t, err, "an unknown family")
	qualRecordPut(t, store, key(token, 1), held)

	ready := sp238SReady(t, w.ceb)
	for label, run := range map[string]func() ([]byte, error){
		"a phase with no condition of its own": func() ([]byte, error) {
			return (&setupPhaseOf{origin: w.origin, phase: "SETUP_SEALED"}).verifyPhaseAcknowledgement(token,
				sp238SBinding(w.ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", w.ceb.commitment(t)), 0, nil, items, [][]byte{{1}})
		},
		"the binding of another phase": func() ([]byte, error) {
			return (&setupPhaseOf{origin: w.origin, phase: "DRWAQuiescenceAck"}).verifyPhaseAcknowledgement(token, ready, 0, nil, items, [][]byte{{1}})
		},
		"the binding of another token": func() ([]byte, error) {
			return readiness.verifyPhaseAcknowledgement([]byte("OTHER-abcdef"), ready, 0, nil, items, [][]byte{{1}})
		},
		"a shard the network has not": func() ([]byte, error) {
			return readiness.verifyPhaseAcknowledgement(token, ready, 3, nil, items, [][]byte{{1}})
		},
		"no reader of final items": func() ([]byte, error) {
			return readiness.verifyPhaseAcknowledgement(token, ready, 0, nil, nil, [][]byte{{1}})
		},
		"a binding that does not decode": func() ([]byte, error) {
			return readiness.verifyPhaseAcknowledgement(token, []byte{0xff}, 0, nil, items, [][]byte{{1}})
		},
		"the reader's own refusal": func() ([]byte, error) {
			return readiness.verifyPhaseAcknowledgement(token, ready, 0, nil, items, [][]byte{{1}})
		},
	} {
		attachment, e := run()
		require.Error(t, e, label)
		require.Nil(t, attachment, label)
	}

	// An unknown phase has no instance; and the seal's redrive, with the
	// record SETUP_SEALED but the body gone, cannot derive the seal's binding.
	_, err = w.origin.transition(token, "REQUALIFYING")
	require.Error(t, err)
	drivers := sp238SDriversOver(t, w.origin, store)
	qualRecordPut(t, store, sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"))
	qualRecordPut(t, store, key(token, 1), nil)
	_, _, err = drivers.Drive(sp238SDrive("DRWARedriveLifecycleSeal", token, []byte{0, 0, 0, 1}), 1000)
	require.Error(t, err, "the seal's binding cannot be derived")
}

// The readiness phase on the metachain with the shards' acknowledgements
// arriving in another order than the shards' numbers, each presented twice,
// and with every metachain owner rebuilt over the committed store at each
// boundary (after the phase is opened, after each credit): a restart loses
// nothing and credits nothing twice, the order does not matter, and the phase
// is full only when the last shard is credited.
func TestQualSP238SReadinessAcknowledgementsReorderedDuplicatedAndAcrossRestarts(t *testing.T) {
	w := sp238SSetupMetaNew(t, "preserve-and-close")
	token := w.token()
	ready := sp238SReady(t, w.ceb)
	transfers := w.open("SETUP_READY_ACK")
	restart := func() {
		_, err := w.meta.store.Commit()
		require.NoError(t, err)
		gate := sp238Gate(t, w.meta.store)
		w.build(gate, w.meta.store)
	}
	restart()
	// The opened phase survives: it cannot be opened again by the rebuilt owner.
	w.refused("the phase opened again after a restart", func() error {
		_, e := w.origin.OpenPhase(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK", 1000)
		return e
	})
	var shards []*sp238SSetupShard
	for id := uint32(0); id < 3; id++ {
		shards = append(shards, w.shard(id, 9, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), transfers[id]) }))
	}
	ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, ready), sp238SItemKey(setupReadinessStatePrefix, ready)
	transition := func() convergenceTransition {
		tr, err := w.origin.transition(token, "SETUP_READY_ACK")
		require.NoError(t, err)
		return tr
	}
	full := func() bool {
		key, binding, err := w.records.encode(transition())
		require.NoError(t, err)
		progress, err := w.records.load(key, binding, 3)
		require.NoError(t, err)
		return progress.full()
	}
	for n, id := range []int{2, 0, 1} {
		s := shards[id]
		require.False(t, full(), "not full before shard %d", id)
		require.NoError(t, w.present("SETUP_READY_ACK", s, ackKey, [][]byte{s.evidence(t, stateKey)}), "shard %d", id)
		require.Equal(t, n+1, w.credited(transition()))
		// The same acknowledgement again, before and after a restart.
		require.NoError(t, w.present("SETUP_READY_ACK", s, ackKey, [][]byte{s.evidence(t, stateKey)}))
		require.Equal(t, n+1, w.credited(transition()), "a repeat credits nothing")
		restart()
		require.Equal(t, n+1, w.credited(transition()), "the credit survives the restart")
		require.NoError(t, w.present("SETUP_READY_ACK", s, ackKey, [][]byte{s.evidence(t, stateKey)}))
		require.Equal(t, n+1, w.credited(transition()), "a repeat after the restart credits nothing")
	}
	require.True(t, full(), "every shard credited, in the order 2, 0, 1")
}

// Owner entry 67: "both records jointly form one authenticated
// acknowledgement". For the two setup phases a shard produces itself
// (readiness and quiescence), a shard's two items — its acknowledgement and
// its state commitment — each canonically
// final, but final in DIFFERENT executed headers of that shard under the same
// metachain block, are not one acknowledgement: the shard is not credited and
// nothing is written, in either order. The same two items final in one
// executed header, either of the two, are credited. Every evidence here is
// real and verifies; no value is false. The fixture technique is Lane H's
// (its qual_sp238_h_two_headers_test.go): one carrying header of the shard
// with two execution results under one metachain block.
func TestQualSP238SSetupAcknowledgementItemsOfTwoExecutedHeadersAreNotJoint(t *testing.T) {
	type world struct {
		w             *sp238SSetupMeta
		s             *sp238SSetupShard
		phase         string
		first, second []byte
		ack, state    [2]canonicalResultWitness
	}
	build := func(phase string) *world {
		m := sp238SSetupMetaNew(t, "preserve-and-close")
		binding := sp238SReady(t, m.ceb)
		statePrefix := setupReadinessStatePrefix
		transfers := m.open("SETUP_READY_ACK")
		_, err := m.meta.store.Commit()
		require.NoError(t, err)
		var s *sp238SSetupShard
		if phase == "SETUP_READY_ACK" {
			s = m.shard(0, 9, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), transfers[0]) })
		} else {
			// Behind the seal (the metachain's record planted, as in the
			// phase test; the shard applies the seal through the seal owner),
			// with the shard's accumulator as its quiescence source — which
			// no product node installs yet.
			qualRecordPut(t, m.meta.store, sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"))
			_, err = m.meta.store.Commit()
			require.NoError(t, err)
			calls := m.open("DRWAQuiescenceAck")
			_, err = m.meta.store.Commit()
			require.NoError(t, err)
			binding = sp238SBinding(m.ceb, "DRWAQuiescenceAck", "SETUP_SEALED", "SETUP_SEALED", m.ceb.commitment(t))
			statePrefix = setupQuiescenceStatePrefix
			s = m.shard(0, 9, func(s *sp238SSetupShard) {
				function := s.setup(true).Function()
				s.deliver(function, transfers[0])
				require.Equal(t, binding, sp238SSeal(t, s.node, m.ceb))
				s.deliver(function, calls[0])
			})
		}
		f := s.f
		store := f.s.qualNativeStore
		ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, binding), sp238SItemKey(statePrefix, binding)
		witness := func(key []byte) canonicalResultWitness {
			out := cloneCanonicalResultWitness(f.w)
			var buildErr error
			out.Account, buildErr = f.reader.accounts.BuildNativeWitness(f.s, f.hash(f.w.Account.Header), 0, core.SystemAccountAddress, key, f.w.Account, 1<<20)
			require.NoError(t, buildErr)
			return out
		}
		x := &world{w: m, s: s, phase: phase}
		// The first executed header: both items are in its state.
		firstRaw := bytes.Clone(f.w.Account.ExecutedHeader)
		x.first = f.hash(firstRaw)
		require.Equal(t, s.origin, x.first)
		carrying := &block.HeaderV3{}
		require.NoError(t, f.r.codec.marshaller.Unmarshal(carrying, f.w.Account.Header))
		require.Len(t, carrying.ExecutionResults, 1)
		firstResult := carrying.ExecutionResults[0]
		x.ack[0], x.state[0] = witness(ackKey), witness(stateKey)

		// The second executed header of the same shard: a later block that
		// changed something else. Both items are still in its state.
		sp238Plant(t, store, []byte("DRWA@an-unrelated-later-item"), []byte{7})
		root, err := store.Commit()
		require.NoError(t, err)
		require.NotEqual(t, firstResult.BaseExecutionResult.RootHash, root)
		second := &block.HeaderV3{Nonce: 10, Round: 22, Epoch: 3, ShardID: 0, ChainID: []byte("unit-chain")}
		f.w.Account.ExecutedHeader = f.encode(t, second)
		x.second = f.hash(f.w.Account.ExecutedHeader)
		require.NotEqual(t, x.first, x.second)
		both := &block.HeaderV3{Nonce: 15, Round: 25, Epoch: 4, ShardID: 0, ChainID: []byte("unit-chain"),
			ExecutionResults: []*block.ExecutionResult{firstResult, {BaseExecutionResult: &block.BaseExecutionResult{
				HeaderHash: x.second, HeaderNonce: 10, HeaderRound: 22, HeaderEpoch: 3, RootHash: root}}}}
		f.w.Account.Header = f.encode(t, both)
		f.w.HeaderProof = f.proof(t, both, f.w.Account.Header)
		f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
		require.Len(t, f.metas[0].ShardInfo, 1)
		later := f.metas[0].ShardInfo[0]
		later.HeaderHash, later.Nonce, later.Round = x.second, 10, 22
		f.metas[0].ShardInfo = append(f.metas[0].ShardInfo, later)
		f.rechain(t)
		x.ack[1], x.state[1] = witness(ackKey), witness(stateKey)
		// The first header's witnesses under the same carrying header and
		// metachain chain, with the account and data proofs of its own root.
		for _, old := range []*canonicalResultWitness{&x.ack[0], &x.state[0]} {
			account := old.Account
			*old = cloneCanonicalResultWitness(f.w)
			account.Header = bytes.Clone(f.w.Account.Header)
			account.ExecutedHeader = bytes.Clone(firstRaw)
			old.Account = account
		}
		m.meta.block.hash, m.meta.block.header = f.bHash, f.w.Consumer
		return x
	}
	present := func(x *world, ackOf, stateOf int) error {
		origin := [2][]byte{x.first, x.second}[ackOf]
		return x.w.presenter.Acknowledge(ConvergenceFamilySetup, x.phase, x.w.token(), 0, origin,
			sp223Evidence(t, x.ack[ackOf]), [][]byte{sp223Evidence(t, x.state[stateOf])})
	}
	credited := func(x *world) int {
		tr, err := x.w.origin.transition(x.w.token(), x.phase)
		require.NoError(t, err)
		return x.w.credited(tr)
	}

	for _, phase := range []string{"SETUP_READY_ACK", "DRWAQuiescenceAck"} {
		x := build(phase)
		for _, mixed := range [][2]int{{0, 1}, {1, 0}} {
			x.w.refused(phase+": the items of two executed headers", func() error { return present(x, mixed[0], mixed[1]) })
			require.Zero(t, credited(x), "%s: acknowledgement item of header %d, state item of header %d", phase, mixed[0], mixed[1])
		}
		// Both items of the second executed header: one acknowledgement.
		require.NoError(t, present(x, 1, 1), phase)
		require.Equal(t, 1, credited(x), phase)
		// And, in a world of its own, both items of the first executed header.
		other := build(phase)
		require.NoError(t, present(other, 0, 0), phase)
		require.Equal(t, 1, credited(other), phase)
	}
}

// No completion by time (brief item 9; case P14: "no completed status
// inferred by timeout"). A readiness phase with two of three shards credited
// is left for a thousand epochs: the one clock-like input the metachain's
// setup owners see in this world — the epoch of the metachain block in
// execution, which the convergence host and the funding owner read — is
// advanced, with the owners rebuilt over the committed store at intervals.
// The phase stays incomplete and credits nothing; it is not reopened; the
// third shard's acknowledgement, presented at the end, is what completes it.
//
// What this shows by construction rather than by search: the phase records
// and the setup origin take no time, round or nonce as input at all; the
// seal and the open read the header time only for a certificate's window.
func TestQualSP238SAnIncompletePhaseIsNotCompletedByTime(t *testing.T) {
	w := sp238SSetupMetaNew(t, "burn-and-retire")
	token := w.token()
	ready := sp238SReady(t, w.ceb)
	transfers := w.open("SETUP_READY_ACK")
	_, err := w.meta.store.Commit()
	require.NoError(t, err)
	var shards []*sp238SSetupShard
	for id := uint32(0); id < 3; id++ {
		shards = append(shards, w.shard(id, 9, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), transfers[id]) }))
	}
	ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, ready), sp238SItemKey(setupReadinessStatePrefix, ready)
	for _, s := range shards[:2] {
		require.NoError(t, w.present("SETUP_READY_ACK", s, ackKey, [][]byte{s.evidence(t, stateKey)}))
	}
	_, err = w.meta.store.Commit()
	require.NoError(t, err)
	observe := func() (int, bool) {
		tr, e := w.origin.transition(token, "SETUP_READY_ACK")
		require.NoError(t, e)
		key, binding, e := w.records.encode(tr)
		require.NoError(t, e)
		progress, e := w.records.load(key, binding, 3)
		require.NoError(t, e)
		return w.credited(tr), progress.full()
	}
	root, _ := w.state()
	started := w.meta.block.epoch
	for step := 1; step <= 1000; step++ {
		w.meta.block.epoch = started + uint32(step)
		if step%100 == 0 {
			w.build(sp238Gate(t, w.meta.store), w.meta.store)
		}
		credited, full := observe()
		require.Equal(t, 2, credited, "epoch +%d", step)
		require.False(t, full, "epoch +%d", step)
	}
	after, _ := w.state()
	require.Equal(t, root, after, "a thousand epochs wrote nothing")
	w.refused("the phase is still open: it is not opened again", func() error {
		_, e := w.origin.OpenPhase(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK", 1000)
		return e
	})
	// The third shard's acknowledgement, a thousand epochs later, completes it.
	last := shards[2]
	require.NoError(t, w.present("SETUP_READY_ACK", last, ackKey, [][]byte{last.evidence(t, stateKey)}))
	credited, full := observe()
	require.Equal(t, 3, credited)
	require.True(t, full)
}

// A phase's opening that cannot be completed writes NOTHING (DEFECTS items
// 36 and 37, the drivers' side): with too little gas for the fan-out, or with
// less room in the chain-global budget than the opening retains — the phase's
// receipt, its progress record and the funding record of the fan-out, three
// new records — the driver operation is refused before its first write: the
// journal has no entry and the root is the one before, without any revert by
// the caller. The owner does not rely on the processor returning the journal
// of a failed call. From the smallest sufficient limit on each axis the
// opening succeeds; the boundaries are found here, not assumed, and every
// limit below them is run.
func TestQualSP238SPhaseOpeningThatCannotCompleteWritesNothing(t *testing.T) {
	build := func(limits RegistrationResourceLimits) *sp238SSetupMeta {
		w := &sp238SSetupMeta{t: t, meta: sp223New(t, limits), ceb: sp238SCEB(t, "burn-and-retire", qualContainmentAddress)}
		gate := sp238Gate(t, w.meta.store)
		w.ceb.install(t, gate, -1)
		qualRecordPut(t, w.meta.store, sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "SETUP"))
		_, err := w.meta.store.Commit()
		require.NoError(t, err)
		w.build(gate, w.meta.store)
		return w
	}
	attempt := func(limits RegistrationResourceLimits, gas uint64) (error, bool) {
		w := build(limits)
		root, journal := w.state()
		_, err := w.origin.OpenPhase(&vmcommon.VMOutput{}, w.token(), "SETUP_READY_ACK", gas)
		after, journalAfter := w.state()
		return err, bytes.Equal(root, after) && journal == journalAfter
	}
	ample := sp223Ample()
	needed, err := build(ample).funding.Quote(SetupPhaseCarrierClass, 3)
	require.NoError(t, err)
	opened, _ := attempt(ample, needed)
	require.NoError(t, opened, "the control: with the fan-out's gas and an ample budget the phase opens")
	for _, gas := range []uint64{0, 1, needed / 2, needed - 1} {
		refused, untouched := attempt(ample, gas)
		require.Error(t, refused, "gas %d of %d", gas, needed)
		require.True(t, untouched, "gas %d of %d: nothing written", gas, needed)
	}
	for _, axis := range []string{"Records", "RetainedBytes", "NewRecordsPerEpoch"} {
		with := func(n uint64) RegistrationResourceLimits {
			limits := ample
			switch axis {
			case "Records":
				limits.Records = n
			case "RetainedBytes":
				limits.RetainedBytes = n
			default:
				limits.NewRecordsPerEpoch = n
			}
			return limits
		}
		low, high := uint64(0), uint64(1<<16)
		refused, _ := attempt(with(high), needed)
		require.NoError(t, refused, axis)
		for high-low > 1 {
			middle := low + (high-low)/2
			if e, _ := attempt(with(middle), needed); e == nil {
				high = middle
			} else {
				low = middle
			}
		}
		step := uint64(1)
		if high > 64 {
			step = high / 64
		}
		for n := uint64(1); n < high; n += step {
			e, untouched := attempt(with(n), needed)
			require.Error(t, e, "%s %d", axis, n)
			require.True(t, untouched, "%s %d: nothing written", axis, n)
		}
		e, untouched := attempt(with(high-1), needed)
		require.Error(t, e, "%s %d", axis, high-1)
		require.True(t, untouched, "%s %d: nothing written", axis, high-1)
		t.Logf("%s: the opening succeeds from %d", axis, high)
	}
}
