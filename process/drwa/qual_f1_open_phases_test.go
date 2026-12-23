package drwa

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type f1PreSealSource struct {
	err    error
	checks int
}

func (s *f1PreSealSource) IsInterfaceNil() bool { return s == nil }
func (s *f1PreSealSource) VerifyPreSealAdminFence([]byte, uint64, []byte) error {
	s.checks++
	return s.err
}
func (s *f1PreSealSource) VerifyCompletePreSealAdminState([]byte, uint64, []byte, uint32, []byte) error {
	s.checks++
	return s.err
}

func TestQualF1PendingPreSealPhase(t *testing.T) {
	w := sp238SSetupMetaNew(t, "preserve-and-close")
	token := w.token()
	_, _, err := w.origin.Phase(SetupPreSealAdminPhase)
	require.Error(t, err)
	w.origin.RequirePreSealAdminPhase()
	require.Equal(t, []string{setupReadinessPhase, SetupPreSealAdminPhase}, w.origin.transitionPhases("SETUP_SEALED"))
	w.refused("absent complete fence proof", func() error {
		_, e := w.origin.OpenPhase(&vmcommon.VMOutput{}, token, SetupPreSealAdminPhase, 1000)
		return e
	})
	fence := &f1PreSealSource{}
	require.Error(t, w.origin.SetPreSealAdminFence(nil))
	require.NoError(t, w.origin.SetPreSealAdminFence(fence))
	require.Error(t, w.origin.SetPreSealAdminFence(fence))
	source, check, err := w.origin.Phase(SetupPreSealAdminPhase)
	require.NoError(t, err)
	require.NoError(t, w.presenter.SetPhase(ConvergenceFamilySetup, SetupPreSealAdminPhase, source, check))
	w.refused("readiness has not completed", func() error {
		_, e := w.origin.OpenPhase(&vmcommon.VMOutput{}, token, SetupPreSealAdminPhase, 1000)
		return e
	})
	readyCalls := w.open(setupReadinessPhase)
	ready := sp238SReady(t, w.ceb)
	for id := uint32(0); id < 3; id++ {
		shard := w.shard(id, 42, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), readyCalls[id]) })
		require.NoError(t, w.present(setupReadinessPhase, shard, sp238SItemKey(convergenceAckPrefix, ready),
			[][]byte{shard.evidence(t, sp238SItemKey(setupReadinessStatePrefix, ready))}))
		_, res, e := w.origin.Outcome(sp237Callback(id, shard.outputs[0]))
		require.NoError(t, e)
		require.True(t, res.Applied)
	}
	f1ReadFaults(t, w.meta.store, func() error { return w.origin.verifyPreSealReadiness(token) })
	nativeMarshaller := w.origin.codec.marshaller
	fault := &sp237Marshaller{Marshalizer: nativeMarshaller}
	w.origin.codec.marshaller = fault
	for at := 1; ; at++ {
		require.Less(t, at, 200)
		fault.at, fault.calls, fault.hit = at, 0, false
		root, journal := w.state()
		e := w.origin.verifyPreSealReadiness(token)
		after, afterJournal := w.state()
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		if !fault.hit {
			require.NoError(t, e)
			break
		}
		require.Error(t, e)
	}
	w.origin.codec.marshaller = nativeMarshaller
	calls := w.open(SetupPreSealAdminPhase)
	_, err = w.meta.store.Commit()
	require.NoError(t, err)
	tr, err := w.origin.transition(token, SetupPreSealAdminPhase)
	require.NoError(t, err)
	_, binding, err := w.records.encode(tr)
	require.NoError(t, err)
	ackKey := sp238SItemKey(convergenceAckPrefix, binding)
	stateKey := sp238SItemKey(setupPreSealAdminPrefix, binding)
	for id := uint32(0); id < 3; id++ {
		s := w.shard(id, 43, func(s *sp238SSetupShard) {
			owner := s.setup(false)
			root, journal := qualSP224State(t, s.node.store)
			require.Error(t, owner.Produce(token, 1, SetupPreSealAdminPhase, binding))
			after, afterJournal := qualSP224State(t, s.node.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
			local := &f1PreSealSource{err: ErrSetupAdminState}
			require.Error(t, owner.SetPreSealAdminSource(nil))
			require.NoError(t, owner.SetPreSealAdminSource(local))
			require.Error(t, owner.SetPreSealAdminSource(local))
			require.Error(t, owner.Produce(token, 1, SetupPreSealAdminPhase, binding))
			after, afterJournal = qualSP224State(t, s.node.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
			local.err = nil
			require.Error(t, owner.Produce(token, 1, SetupPreSealAdminPhase, binding), "local readiness absent")
			s.deliver(owner.Function(), readyCalls[id])
			require.Error(t, owner.Produce(token, 1, SetupPreSealAdminPhase, []byte("wrong binding")))
			local.err = ErrSetupAdminState
			require.Error(t, owner.Produce(token, 1, SetupPreSealAdminPhase, binding))
			local.err = nil
			s.deliver(owner.Function(), calls[id])
			f1ReadFaults(t, s.node.store, func() error { return owner.Produce(token, 1, SetupPreSealAdminPhase, binding) })
			require.NoError(t, owner.Produce(token, 1, SetupPreSealAdminPhase, binding))
			local.err = ErrSetupAdminState
			require.Error(t, owner.Produce(token, 1, SetupPreSealAdminPhase, binding))
			require.Positive(t, local.checks)
		})
		fence.err = ErrSetupAdminState
		w.refused("fence no longer held", func() error { return w.present(SetupPreSealAdminPhase, s, ackKey, [][]byte{s.evidence(t, stateKey)}) })
		fence.err = nil
		if id == 0 {
			// Read-only canonical item verification must refuse any unavailable
			// current rulebook/admin observation before granting credit. The
			// native presenter below independently proves the shard item.
			value := s.node.value(stateKey)
			header := []byte("fixture-shard-header")
			f1ReadFaults(t, w.meta.store, func() error {
				_, e := check.verifyPhaseAcknowledgement(token, binding, id, header,
					func(key, _ []byte) ([]byte, []byte, error) {
						require.Equal(t, stateKey, key)
						return header, value, nil
					}, [][]byte{[]byte("fixture-item")})
				return e
			})
		}
		w.refused("missing second item", func() error { return w.present(SetupPreSealAdminPhase, s, ackKey, nil) })
		require.NoError(t, w.present(SetupPreSealAdminPhase, s, ackKey, [][]byte{s.evidence(t, stateKey)}))
		_, result, e := w.origin.Outcome(sp237Callback(id, s.outputs[1]))
		require.NoError(t, e)
		require.True(t, result.Applied)
		// Reconstruct the real origin, presenter and funding owners at
		// each committed ACK boundary. The complete fence supplier above
		// remains explicitly test-scoped.
		w.meta.restart()
		w.build(sp238Gate(t, w.meta.store), w.meta.store)
		w.origin.RequirePreSealAdminPhase()
		require.NoError(t, w.origin.SetPreSealAdminFence(fence))
		source, check, e = w.origin.Phase(SetupPreSealAdminPhase)
		require.NoError(t, e)
		require.NoError(t, w.presenter.SetPhase(ConvergenceFamilySetup, SetupPreSealAdminPhase, source, check))
		require.Equal(t, int(id)+1, w.credited(tr))
		expected, e := setupExpectedAdmin(w.origin.codec, token, 1, w.ceb.hash)
		require.NoError(t, e)
		if id < 2 {
			w.refused("incomplete pre-seal ACK set after reconstruction", func() error {
				return w.origin.verifyAllShardAdminState(token, 1, w.ceb.hash, expected, 3)
			})
		} else {
			require.NoError(t, w.origin.verifyAllShardAdminState(token, 1, w.ceb.hash, expected, 3))
		}
	}
	require.Equal(t, 3, w.credited(tr))
	require.NoError(t, w.origin.verifyPreSealFence(token, 1, w.ceb.hash))
}

// This fixture establishes exact retained control-carrier states via the
// owning funding API, not via a planted COMPLETE bitmap.
func f1ControlFixture(t *testing.T, o *sp238SOps, refuse func()) *SetupControlCompletion {
	w := o.m
	token := o.i.token
	f := w.funding
	// Use all classes in this isolated funding fixture.
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{
		RegistryDeltaCarrierClass: sp232Price(), BootstrapStateCarrierClass: sp232Price(), ActivationStateCarrierClass: sp232Price(), SetupPhaseCarrierClass: sp238SPrices[SetupPhaseCarrierClass], LifecycleSealCarrierClass: sp238SPrices[LifecycleSealCarrierClass],
	})})
	require.NoError(t, err)
	f.args.Prices = prices
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	r, err := NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: o.accounts, Marshaller: m, Hasher: h, Block: w.meta.block, Funding: f, Gas: func() uint64 { return 0 }, Shards: 3, Limits: w.meta.limits, RecordBytes: 4096})
	require.NoError(t, err)
	phase, err := NewBootstrapReadinessOrigin(ArgsBootstrapReadinessOrigin{Accounts: o.accounts, Marshaller: m, Hasher: h, RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64, MaxMembers: 5, Shards: 3})
	require.NoError(t, err)
	b, err := NewBootstrapStateOrigin(ArgsBootstrapStateOrigin{Phase: phase, Funding: f, Members: r, Readiness: &sp238Readiness{}})
	require.NoError(t, err)
	a, err := NewActivationStateOrigin(phase, f)
	require.NoError(t, err)
	_, err = NewSetupControlCompletion(nil, b, a, w.origin)
	require.Error(t, err)
	control, err := NewSetupControlCompletion(r, b, a, w.origin)
	require.NoError(t, err)
	require.NoError(t, o.ops.SetControlCompletion(control))
	require.Error(t, o.ops.SetControlCompletion(control))
	require.NoError(t, r.Withhold(o.accounts, token, 1, nil))
	complete := func(class string, effect []byte) {
		res, e := f.Accept(class, effect, 3, 1<<29)
		require.NoError(t, e)
		for shard := uint32(0); shard < 3; shard++ {
			if refuse != nil {
				refuse()
			}
			_, e = f.Outcome(class, effect, shard, res.LegGas)
			require.NoError(t, e)
		}
	}
	complete(RegistryDeltaCarrierClass, registryDeltaEffect(token, 1))
	bt, err := phase.transition(token)
	require.NoError(t, err)
	_, binding, err := (&convergenceRecords{codec: phase.codec, maxShards: 3}).encode(bt)
	require.NoError(t, err)
	preimage, err := phase.codec.frame([]byte(bootstrapStateEffectTag), binding)
	require.NoError(t, err)
	complete(BootstrapStateCarrierClass, h.Compute(string(preimage)))
	ae, err := a.activationEffect(token, w.ceb.hash)
	require.NoError(t, err)
	complete(ActivationStateCarrierClass, ae)
	return control
}

func TestQualF1PendingControlCompletion(t *testing.T) {
	o := sp238SOpsNew(t)
	w, token := o.m, o.i.token
	tr, err := w.origin.transition(token, setupReadinessPhase)
	require.NoError(t, err)
	phases := []convergenceTransition{tr}
	refuse := func() {
		w.refused("incomplete control funding", func() error { return o.ops.control.verify(token, 1, w.ceb.hash, "SETUP_SEALED", phases) })
	}
	control := f1ControlFixture(t, o, refuse)
	refuse()
	_, binding, err := (&convergenceRecords{codec: w.origin.codec, maxShards: 3}).encode(tr)
	require.NoError(t, err)
	preimage, err := w.origin.codec.frame([]byte(setupPhaseEffectTag), binding)
	require.NoError(t, err)
	effect := w.origin.codec.hasher.Compute(string(preimage))
	reservation, err := w.funding.Accept(SetupPhaseCarrierClass, effect, 3, 1000)
	require.NoError(t, err)
	for shard := uint32(0); shard < 3; shard++ {
		refuse()
		_, err = w.funding.Outcome(SetupPhaseCarrierClass, effect, shard, reservation.LegGas)
		require.NoError(t, err)
	}
	require.NoError(t, control.verify(token, 1, w.ceb.hash, "SETUP_SEALED", phases))
	// A terminal funding record is not a classified native readiness parent.
	// This existing component only stands up setup, not the joined bootstrap.
	b, err := NewBootstrapStateOrigin(ArgsBootstrapStateOrigin{Phase: control.bootstrap, Funding: w.funding, Members: control.registration, Readiness: &sp238Readiness{}})
	require.NoError(t, err)
	_, err = NewNativeSetupControlCompletion(control.registration, b, control.activation, w.origin)
	require.Error(t, err, "the actual bootstrap family owner has not been bound")
	require.NoError(t, w.host.SetFamilyOwner(ConvergenceFamilyBootstrap, control.bootstrap))
	native, err := NewNativeSetupControlCompletion(control.registration, b, control.activation, w.origin)
	require.NoError(t, err)
	nativeOps, err := NewSetupOperations(o.ops.args)
	require.NoError(t, err)
	require.NoError(t, nativeOps.SetControlCompletion(native))
	require.True(t, nativeOps.preOpenInventoryRequired)
	require.Same(t, nativeOps, w.origin.openInventory)
	w.refused("terminal funding cannot stand for completed native activation readiness", func() error {
		return native.verify(token, 1, w.ceb.hash, "SETUP_SEALED", phases)
	})

	f1ReadFaults(t, w.meta.store, func() error { return control.verify(token, 1, w.ceb.hash, "SETUP_SEALED", phases) })
	require.Error(t, control.verify(token, 2, w.ceb.hash, "SETUP_SEALED", phases))
	require.Error(t, control.verify(token, 1, w.ceb.hash, "OPEN", phases))
	require.Error(t, control.verify(token, 1, w.ceb.hash, "SETUP_SEALED", nil))
	wrong := tr
	wrong.version = 2
	require.Error(t, control.verify(token, 1, w.ceb.hash, "SETUP_SEALED", []convergenceTransition{wrong}))
	wrong = tr
	wrong.shards = nil
	require.Error(t, control.verify(token, 1, w.ceb.hash, "SETUP_SEALED", []convergenceTransition{wrong}))
	_, err = controlBindingEffect(w.origin.codec, make([]byte, 4096), setupPhaseEffectTag)
	require.Error(t, err)
	_, _, err = setupPreSealItem(w.origin.codec, make([]byte, 4096), 0, w.ceb.hash)
	require.Error(t, err)
}

// Exercise native storage faults without changing the proof semantics.
var errF1SelectedNativeReadFault = errors.New("selected native read fault")

func f1ReadFaults(t *testing.T, store *qualNativeStore, run func() error) {
	t.Helper()
	native := store.AccountsAdapter
	fault := &sp238FaultStore{AccountsAdapter: native, failure: errF1SelectedNativeReadFault}
	store.AccountsAdapter = &sp238SWritableFaultStore{fault}
	defer func() { store.AccountsAdapter = native }()
	for _, loads := range []bool{false, true} {
		for at := 1; ; at++ {
			require.Less(t, at, 300)
			fault.failRead, fault.failLoad = 0, 0
			root, journal := qualSP224State(t, store)
			fault.reads, fault.loads = 0, 0
			if loads {
				fault.failLoad = at
			} else {
				fault.failRead = at
			}
			err := run()
			hit := (loads && fault.loads >= at) || (!loads && fault.reads >= at)
			fault.failRead, fault.failLoad = 0, 0
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
			if !hit {
				require.NoError(t, err)
				break
			}
			require.Error(t, err)
			// Round 57: the same position with a missing trie node.
			r57RerunMissing(t, fault, loads, at, run, "f1 native read")
			after, afterJournal = qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		}
	}
}

func f1PendingProfile(t *testing.T, testInputs ...string) factoryCore.DRWASyntheticLifecycleInputs {
	t.Helper()
	configs := &config.Configs{}
	var err error
	configs.GeneralConfig, err = common.LoadMainConfig("../../cmd/node/config/config.toml")
	require.NoError(t, err)
	configs.EpochConfig, err = common.LoadEpochConfig("../../cmd/node/config/enableEpochs.toml")
	require.NoError(t, err)
	configs.RoundConfig, err = common.LoadRoundConfig("../../cmd/node/config/enableRounds.toml")
	require.NoError(t, err)
	configs.EconomicsConfig, err = common.LoadEconomicsConfig("../../cmd/node/config/economics.toml")
	require.NoError(t, err)
	configs.RatingsConfig, err = common.LoadRatingsConfig("../../cmd/node/config/ratings.toml")
	require.NoError(t, err)
	proposal, err := os.ReadFile("../../docs/drwa/SYNTHETIC_PROFILE_PROPOSAL.toml")
	require.NoError(t, err)
	raw := append([]byte("DRWAEnforcementEnableEpoch = 12\n"), proposal...)
	for _, extra := range testInputs {
		raw = append(raw, []byte(extra)...)
	}
	path := filepath.Join(t.TempDir(), "drwa.toml")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	candidate, err := factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(configs, path, sha256.Sum256(raw), int64(len(raw)),
		factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
	require.NoError(t, err)
	inputs, ok := candidate.SyntheticLifecycleInputs()
	require.True(t, ok)
	return inputs
}

// In-process phase orchestration with the proposed pinned inputs. The
// complete admin, emergency and fence owners below are TEST ONLY; this is
// not a claim that native SP2-45/46 or SP2-54 owners have been implemented.
func TestQualF1PendingSetupThroughOpen(t *testing.T) {
	t.Run("contract", func(t *testing.T) { f1SetupThroughOpen(t, false) })
	t.Run("canonical emergency head", func(t *testing.T) { f1SetupThroughOpen(t, true) })
}
func f1SetupThroughOpen(t *testing.T, realHead bool, observe ...func(*sp238SOps, []*sp238SSetupShard)) {
	t.Helper()
	f1SetupThroughOpenWithPlan(t, realHead, nil, observe...)
}

func f1SetupThroughOpenWithPlan(t *testing.T, realHead bool, plan []byte, observe ...func(*sp238SOps, []*sp238SSetupShard)) {
	t.Helper()
	f1SetupThroughOpenWithRegistry(t, realHead, plan, nil, nil, observe...)
}

// registry supplies the optional native registry-delivery fixture before the
// setup phases begin. beforeOpen observes the same stores before OPEN delivery.
func f1SetupThroughOpenWithRegistry(t *testing.T, realHead bool, plan []byte, registry func(*sp238SOps), beforeOpen func(*sp238SOps, *sp238SSetupShard), observe ...func(*sp238SOps, []*sp238SSetupShard)) {
	t.Helper()
	f1SetupThroughOpenWithInventoryCheck(t, realHead, plan, registry, beforeOpen, nil, observe...)
}

// A native boundary check ends before the synthetic positive inventory is
// installed. The existing positive tests continue through the same path.
func f1SetupThroughOpenWithInventoryCheck(t *testing.T, realHead bool, plan []byte, registry func(*sp238SOps), beforeOpen func(*sp238SOps, *sp238SSetupShard), nativeCheck func(*sp238SOps, SetupPreOpenEffectInventoryReader, func(string)), observe ...func(*sp238SOps, []*sp238SSetupShard)) {
	t.Helper()
	f1SetupThroughOpenWithInventoryCheckTrie(t, realHead, plan, registry, beforeOpen, nativeCheck, false, observe...)
}

func f1SetupThroughOpenWithInventoryCheckTrie(t *testing.T, realHead bool, plan []byte, registry func(*sp238SOps), beforeOpen func(*sp238SOps, *sp238SSetupShard), nativeCheck func(*sp238SOps, SetupPreOpenEffectInventoryReader, func(string)), auto bool, observe ...func(*sp238SOps, []*sp238SSetupShard)) {
	t.Helper()
	f1SetupThroughOpenWithInventoryCheckTrieMode(t, realHead, plan, registry, beforeOpen, nativeCheck, auto, nil, nil, observe...)
}

// The C2-J preparatory mode continues after a caller installs all three
// explicit inventory inputs. Existing boundary-only callers keep returning
// at nativeCheck; no production OPEN gate or assertion is bypassed.
func f1SetupThroughOpenWithInventoryCheckTrieMode(t *testing.T, realHead bool, plan []byte, registry func(*sp238SOps), beforeOpen func(*sp238SOps, *sp238SSetupShard), nativeCheck func(*sp238SOps, SetupPreOpenEffectInventoryReader, func(string)), auto bool, afterAdminACK func(*sp238SOps, []byte), afterInputsReady func(*sp238SOps, *emergencyReplication, func(string)), observe ...func(*sp238SOps, []*sp238SSetupShard)) {
	t.Helper()
	profile := f1PendingProfile(t)
	var nativeRecord vm.DRWATokenAdminRecord
	var nativeRole []byte
	var testOnlyD1Hash []byte
	o := sp238SOpsForPlanWithTrie(t, plan, auto, func(b *cebBody) {
		if !realHead {
			return
		}
		family := core.ESDTType(b.tokenType).String()
		nativeRole = []byte(core.ESDTRoleLocalMint)
		if family != core.FungibleESDT {
			nativeRole = []byte(core.ESDTRoleNFTCreate)
		}
		nativeRecord = vm.DRWATokenAdminRecord{Owner: ReservedManagerAddress(), TokenType: []byte(family), CanAddSpecialRoles: true, CanTransferNFTCreateRole: family != core.FungibleESDT, Roles: []vm.DRWATokenRoleHolder{{Address: bytes.Clone(b.supplyOrigin), Roles: [][]byte{nativeRole}}}}
		b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{string(nativeRole): {b.supplyOrigin}}, string(nativeRole))
		// TEST-ONLY D1 parameter until X38's registered-association and
		// consent-backed native preimage producer is integrated.
		testOnlyD1Hash = sp238AdminHash(b.token, 1, nativeRecord.Owner, family, tokenAdminFlags(nativeRecord), b.tokenAdminRoleBindings, 3)
		b.expectedTokenAdminStateHash = bytes.Clone(testOnlyD1Hash)
	})
	w, token, issuer := o.m, o.i.token, o.i.ctx.issuer
	if registry != nil {
		registry(o)
	}
	var head *f1EmergencyNode
	var historical *emergencyReplication
	var replicas []*f1EmergencyNode
	subject := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	if realHead {
		all := qualSP227Rosters(t)
		// Both fixture block sources must advance the shared retained budget
		// in the same evaluated epoch (SP2-54 meta blocks use epoch 4).
		w.meta.block.epoch = 4
		head = f1EmergencyNewOnStore(t, core.MetachainShardId, nil, all, w.meta.store)
		historical = &emergencyReplication{owner: head.o, funding: head.funding}
		require.NoError(t, historical.bindHistory())
		for i := uint32(0); i < 3; i++ {
			replicas = append(replicas, f1EmergencyNew(t, i, nil, all))
		}
		head.p.context.CEBHash = bytes.Clone(w.ceb.hash)
		b := head.n.next(false)
		require.NoError(t, head.n.begin(b))
		require.NoError(t, head.stage(head.proposal(subject, EmergencyInitialize, 0)))
		head.finalize(b)
		f1EmergencyReplicateCurrent(t, head, replicas, historical, subject)
	}
	o.ops.args.Registration.args.MaxValidity = profile.MaxCertificateValidityMilliseconds
	control := f1ControlFixture(t, o, nil)
	// Real B uses the fixture's explicit native token/admin values.
	// Registration bootstrap and the administrative/value history owners
	// remain independent fixture inputs; this is not a native node run.
	put := func(store state.AccountsAdapter, address, key, value []byte) {
		a, e := store.LoadAccount(address)
		require.NoError(t, e)
		require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue(key, value))
		require.NoError(t, store.SaveAccount(a))
	}
	if realHead {
		if w.nativeRoleHistory {
			reader, e := systemSmartContracts.NewDRWABurnRoleReader(o.accounts, w.origin.codec.marshaller)
			require.NoError(t, e)
			initial, e := reader.TokenAdminRecord(token)
			require.NoError(t, e)
			require.Empty(t, initial.Roles, "native registration leaves the selected role unassigned")
		} else {
			raw, e := w.origin.codec.marshaller.Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: nativeRecord.Owner, TokenType: nativeRecord.TokenType, CanAddSpecialRoles: true, CanTransferNFTCreateRole: nativeRecord.CanTransferNFTCreateRole, SpecialRoles: []*systemSmartContracts.ESDTRoles{{Address: w.ceb.body.supplyOrigin, Roles: [][]byte{nativeRole}}}})
			require.NoError(t, e)
			put(o.accounts, core.ESDTSCAddress, token, raw)
			sp238Put(t, o.accounts, []byte(reservedManagerKey), nativeRecord.Owner)
		}
		o.commit()
	} else {
		require.NoError(t, o.ops.SetAdminStateVerifier(o.admin))
	}
	require.NoError(t, o.ops.SetOpenEffects(o.effects))
	require.NoError(t, o.ops.SetSupplyStateVerifier(w.origin))
	require.NoError(t, o.ops.SetPositionTrackingVerifier(w.origin))
	w.origin.RequirePreSealAdminPhase()
	fence := &f1PreSealSource{}
	if realHead {
		reader, e := systemSmartContracts.NewDRWABurnRoleReader(o.accounts, w.origin.codec.marshaller)
		require.NoError(t, e)
		require.Error(t, (*SetupOperations)(nil).BindNativePreSealAdmin(o.effects, reader))
		require.Error(t, o.ops.BindNativePreSealAdmin(nil, reader))
		bad := sp238SEffects2(t, qualRegistrationStore(t, 0))
		require.Error(t, o.ops.BindNativePreSealAdmin(bad, reader))
		oldBound := w.origin.codec.maxBytes
		w.origin.codec.maxBytes = 0
		require.Error(t, o.ops.BindNativePreSealAdmin(o.effects, reader))
		w.origin.codec.maxBytes = oldBound
		require.NoError(t, o.ops.BindNativePreSealAdmin(o.effects, reader))
		require.Error(t, o.ops.BindNativePreSealAdmin(o.effects, reader))
	} else {
		require.NoError(t, w.origin.SetPreSealAdminFence(fence))
	}
	source, check, err := w.origin.Phase(SetupPreSealAdminPhase)
	require.NoError(t, err)
	require.NoError(t, w.presenter.SetPhase(ConvergenceFamilySetup, SetupPreSealAdminPhase, source, check))

	openPhase := func(phase string) ([]vmcommon.OutputTransfer, []byte) {
		output := &vmcommon.VMOutput{}
		_, e := w.origin.OpenPhase(output, token, phase, profile.PhaseAcknowledgementGas)
		require.NoError(t, e)
		tr, e := w.origin.transition(token, phase)
		require.NoError(t, e)
		_, binding, e := w.records.encode(tr)
		require.NoError(t, e)
		o.commit()
		return sp232Transfers(output), binding
	}
	credit := func(phase string, shard *sp238SSetupShard, binding []byte, prefix string, index int) {
		require.NoError(t, w.present(phase, shard, sp238SItemKey(convergenceAckPrefix, binding), [][]byte{shard.evidence(t, sp238SItemKey(prefix, binding))}))
		if realHead && phase == SetupPreSealAdminPhase {
			// Before this ordinary callback, either the whole phase is not
			// yet credited, or the final native funding leg is not terminal.
			root, journal := qualSP224State(t, o.accounts)
			require.Error(t, o.ops.admin.VerifySetupAdminState(token, 1, w.ceb.hash))
			after, afterJournal := qualSP224State(t, o.accounts)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		}
		_, result, e := w.origin.Outcome(sp237Callback(shard.shard, shard.outputs[index]))
		require.NoError(t, e)
		require.True(t, result.Applied)
		o.commit()
	}
	seal := [][]byte{token, o.frame(o.signed("SETUP_SEALED"))}
	open := [][]byte{token, o.frame(o.signed("OPEN"))}
	readyCalls, ready := openPhase(setupReadinessPhase)
	for id := uint32(0); id < 3; id++ {
		s := w.shard(id, 41, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), readyCalls[id]) })
		credit(setupReadinessPhase, s, ready, setupReadinessStatePrefix, 0)
		if o.afterReadiness != nil {
			o.afterReadiness(o, s)
		}
	}
	o.refused("missing admin phase", o.ops.Seal, issuer, seal)
	local := &f1PreSealSource{}
	installLocal := func(s *sp238SSetupShard, owner *SetupShard) {
		if !realHead {
			require.NoError(t, owner.SetPreSealAdminSource(local))
			return
		}
		store := s.node.store
		var index *SetupRoleInventory
		if w.nativeRoleHistory {
			index = s.roleIndex
			require.NotNil(t, index)
			x55C2JMaterializeType(t, o, s)
		} else {
			var e error
			index, e = NewSetupRoleInventory(ArgsOpenEffects{Accounts: store, Marshaller: w.origin.codec.marshaller, Hasher: w.meta.hasher, RecordBytes: 4096})
			require.NoError(t, e)
			empty, e := index.initialValue(token, nil)
			require.NoError(t, e)
			sp238Put(t, store, setupRoleHistoryKey(token), empty)
			sp238Put(t, store, append([]byte(adminTokenKeyPrefix), token...), []byte{0, burnReadinessTypeByte[string(nativeRecord.TokenType)]})
			origin := w.ceb.body.supplyOrigin
			if s.node.coord.ComputeId(origin) == s.node.shard {
				raw, e := w.origin.codec.marshaller.Marshal(&esdt.ESDTRoles{Roles: [][]byte{nativeRole}})
				require.NoError(t, e)
				put(store, origin, append([]byte(adminRolesKeyPrefix), token...), raw)
				require.NoError(t, index.touch(token, origin))
			}
		}
		source, e := NewSetupNativePreSealAdminSource(owner, index)
		require.NoError(t, e)
		require.NoError(t, owner.SetPreSealAdminSource(source))
	}
	if w.nativeRoleHistory {
		w.nativeAdmin = x55C2JOpenNativeAdmin(t, o, nativeRole)
		o.commit()
		id := w.ceb.body.supplyOriginShard
		s := w.shard(id, 42, func(s *sp238SSetupShard) {
			owner := s.setup(false)
			installLocal(s, owner)
			s.deliver(owner.Function(), readyCalls[id])
			x55C2JApplyNativeAdmin(t, o, s, owner, nativeRole, w.nativeAdmin)
		})
		w.meta.block.hash, w.meta.block.header = s.f.bHash, s.f.w.Consumer
		progress, e := w.nativeAdmin.owner.Acknowledge(w.nativeAdmin.effectID, 0,
			s.evidence(t, w.nativeAdmin.appliedKey), profile.PhaseAcknowledgementGas)
		require.NoError(t, e)
		require.True(t, progress.Closed)
		o.commit()
	}
	adminCalls, adminBinding := openPhase(SetupPreSealAdminPhase)
	phaseNonce := func(n uint64) uint64 {
		if w.nativeRoleHistory {
			return n + 1
		}
		return n
	}
	for id := uint32(0); id < 3; id++ {
		s := w.shard(id, phaseNonce(42), func(s *sp238SSetupShard) {
			owner := s.setup(false)
			installLocal(s, owner)
			s.deliver(owner.Function(), readyCalls[id])
			if w.nativeRoleHistory {
				x55C2JApplyNativeAdmin(t, o, s, owner, nativeRole, w.nativeAdmin)
			}
			s.deliver(owner.Function(), adminCalls[id])
		})
		credit(SetupPreSealAdminPhase, s, adminBinding, setupPreSealAdminPrefix, 1)
	}
	if afterAdminACK != nil {
		// The caller observes the credited native post-activation fixture
		// before SETUP_SEALED; the proposed D1 hash alone credits no ACK.
		afterAdminACK(o, bytes.Clone(testOnlyD1Hash))
	}
	if realHead {
		f5MeasureNativeAllShardAdminState(t, o)
		snap := o.accounts.JournalLen()
		put(o.accounts, core.ESDTSCAddress, token, nil)
		o.refused("native admin state unavailable", o.ops.Seal, issuer, seal)
		require.NoError(t, o.accounts.RevertToSnapshot(snap))
	} else {
		fence.err = ErrSetupAdminState
		o.refused("admin fence no longer held", o.ops.Seal, issuer, seal)
		fence.err = nil
	}
	output, err := o.run(o.ops.Seal, issuer, seal, profile.PhaseAcknowledgementGas)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Equal(t, sp238SLifecycle(string(token), 1, "SETUP_SEALED"), o.lifecycle())
	sealCalls := sp232Transfers(output)
	o.commit()
	qCalls, qBinding := openPhase(setupQuiescencePhase)
	sealed := sp238SBinding(w.ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", w.ceb.commitment(t))
	emergencyOwner := &f1EmergencyOwner{admission: &SetupEmergencyInitializationAdmission{
		Token: token, CEBHash: w.ceb.hash, CEBEpoch: 1, NeverEstablished: true, NoPendingSuccessor: true,
	}}
	var reader CurrentTokenEmergencyHeadReader = emergencyOwner
	if realHead {
		head.p.context.Lifecycle = "SETUP_SEALED"
		b := head.n.next(false)
		require.NoError(t, head.n.begin(b))
		require.NoError(t, head.stage(head.proposal(subject, EmergencyAdd, 1)))
		head.finalize(b)
		f1EmergencyReplicateCurrent(t, head, replicas, historical, subject)
		reader = head.o
	}
	emergency, err := NewSetupTokenEmergencyVerifier(reader)
	require.NoError(t, err)
	require.NoError(t, o.ops.SetEmergencyHead(emergency))
	currentReader := &f1FenceReader{binding: &SetupCurrentFenceBinding{Token: token, CEBHash: w.ceb.hash,
		CEBEpoch: 1, PreparedOwnerAbsent: true, RecoveryFenceInactive: true, RootLineages: [][]byte{}}}
	current, err := NewSetupCurrentFenceVerifier(currentReader, 2, 32)
	require.NoError(t, err)
	require.NoError(t, o.ops.SetOpenFenceVerifier(current))
	for id := uint32(0); id < 3; id++ {
		s := w.shard(id, phaseNonce(43), func(s *sp238SSetupShard) {
			owner := o.setupShardWithQuiescence(s)
			installLocal(s, owner)
			s.deliver(owner.Function(), readyCalls[id])
			if o.afterQuiescenceReadiness != nil {
				o.afterQuiescenceReadiness(s, owner)
			}
			if w.nativeRoleHistory {
				x55C2JApplyNativeAdmin(t, o, s, owner, nativeRole, w.nativeAdmin)
			}
			s.deliver(owner.Function(), adminCalls[id])
			s.deliver(s.sealOwner(owner).Function(), sealCalls[id])
			s.deliver(owner.Function(), qCalls[id])
		})
		require.NoError(t, w.present("SETUP_SEALED", s, sp238SItemKey(convergenceAckPrefix, sealed), w.sealExtra(s)))
		credit(setupQuiescencePhase, s, qBinding, setupQuiescenceStatePrefix, 3)
		if id == 2 {
			o.refused("seal carrier incomplete despite every ACK", o.ops.Open, issuer, open)
		}
		_, result, e := w.gate.Outcome(sp237Callback(id, s.outputs[2]))
		require.NoError(t, e)
		require.True(t, result.Applied)
		o.commit()
	}
	if realHead {
		o.refused("one active token-wide restriction", o.ops.Open, issuer, open)
		b := head.n.next(false)
		require.NoError(t, head.n.begin(b))
		require.NoError(t, head.stage(head.proposal(subject, EmergencyRelease, 0)))
		o.refused("pending release is not a final inactive head", o.ops.Open, issuer, open)
		head.finalize(b)
		require.Equal(t, sp238SLifecycle(string(token), 1, "SETUP_SEALED"), o.lifecycle())
	} else {
		o.refused("no emergency head", o.ops.Open, issuer, open)
		initializer, err := NewSetupEmergencyInitializer(emergencyOwner)
		require.NoError(t, err)
		require.NoError(t, initializer.Initialize(token, 1, w.ceb.hash))
	}
	currentReader.binding.RecoveryFenceInactive = false
	o.refused("current recovery fence", o.ops.Open, issuer, open)
	currentReader.binding.RecoveryFenceInactive = true
	// The isolated world has an activation replica instead of a joined
	// registration run. A generic canonical phase fixture supplies its
	// historical bootstrap credit for testing the reader, not qualification
	// of the real bootstrap additional-evidence producer.
	_, err = control.PreOpenControlInventory(token, 1, w.ceb.hash)
	require.Error(t, err)
	f1Q8bBootstrapHistory(t, w, control)
	inventory, err := control.PreOpenControlInventory(token, 1, w.ceb.hash)
	require.NoError(t, err)
	require.Len(t, inventory, 7)
	for _, item := range inventory {
		require.Equal(t, []uint32{0, 1, 2}, item.Targets)
		if item.Class == RegistryDeltaCarrierClass {
			ordinal, _, e := control.registration.Withheld(token)
			require.NoError(t, e)
			require.Equal(t, registryDeltaEffect(token, ordinal), item.Effect)
		} else {
			require.Len(t, item.Effect, 32)
		}
		require.Len(t, item.ApplicationCommitment, 32)
	}
	f1ReadFaults(t, w.meta.store, func() error { _, e := control.PreOpenControlInventory(token, 1, w.ceb.hash); return e })
	o.ops.RequirePreOpenInventory()
	refuseOpen := func(label string) {
		w.refused(label, func() error {
			_, e := o.run(o.ops.Open, issuer, open, profile.PhaseAcknowledgementGas)
			return e
		})
	}
	refuseOpen("no dynamic effect owners")
	if nativeCheck != nil {
		nativeCheck(o, historical, refuseOpen)
		if afterInputsReady == nil {
			return
		}
	}
	var readers []*f1Q8bEffectReader
	if afterInputsReady == nil {
		readers = []*f1Q8bEffectReader{
			{inventory: f1Q8bOriginFixture(token, w.ceb.hash)},
			{inventory: f1Q8bOriginFixture(token, w.ceb.hash)},
			{inventory: f1Q8bOriginFixture(token, w.ceb.hash)},
		}
		// Before first OPEN, the value origin has explicit empty history.
		// Administrative and emergency origins may have terminal entries.
		readers[1].inventory.Effects = []SetupOriginTerminalEffect{}
		require.Error(t, o.ops.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{}))
		owners := SetupPreOpenEffectOwners{Administrative: readers[0], Value: readers[1], Emergency: readers[2]}
		if realHead {
			owners.Emergency = historical
			readers = readers[:2]
		}
		require.NoError(t, o.ops.SetPreOpenEffectOwners(owners))
		require.Error(t, o.ops.SetPreOpenEffectOwners(owners))
	} else {
		require.NotNil(t, o.ops.preOpenOwners, "C2-J inputs must be explicitly installed")
		require.Same(t, historical, o.ops.preOpenOwners.Emergency)
	}
	if realHead {
		refuseOpen("canonical inactive successor without native dispatch")
		f1EmergencyReplicateCurrent(t, head, replicas, historical, subject)
		observed, e := historical.ReadPreOpenEffectInventory(token, 1, w.ceb.hash)
		require.NoError(t, e)
		require.Len(t, observed.Effects, 3)
		for version := uint64(1); version <= 3; version++ {
			key, entry, e := historical.history(subject, version)
			require.NoError(t, e)
			snapshot := o.accounts.JournalLen()
			sp238Put(t, o.accounts, key, nil)
			refuseOpen("one unknown emergency version")
			require.NoError(t, o.accounts.RevertToSnapshot(snapshot))
			for shard := 0; shard < 3; shard++ {
				missing := bytes.Clone(entry.proofs)
				clear(missing[shard*32 : (shard+1)*32])
				raw, e := historical.funding.codec.frame(entry.raw, missing)
				require.NoError(t, e)
				snap := o.accounts.JournalLen()
				sp238Put(t, o.accounts, key, raw)
				refuseOpen("one missing native emergency target")
				require.NoError(t, o.accounts.RevertToSnapshot(snap))
			}
		}
	}
	for index, reader := range readers {
		previous := reader.inventory
		reader.inventory = nil
		refuseOpen("one unknown effect origin")
		reader.inventory = previous
		reader.err = ErrSetupTransition
		refuseOpen("one unavailable effect origin")
		reader.err = nil
		if index == 1 {
			reader.inventory.Effects = nil
			refuseOpen("unknown value history is not empty")
			reader.inventory.Effects = []SetupOriginTerminalEffect{}
			continue
		}
		proofs := previous.Effects[0].TerminalProofs
		for i, proof := range proofs {
			proofs[i] = nil
			refuseOpen("one missing target terminal proof")
			proofs[i] = proof
		}
	}
	for _, item := range inventory {
		_, key, _, _, e := w.funding.load(item.Class, item.Effect)
		require.NoError(t, e)
		snapshot := o.accounts.JournalLen()
		sp238Put(t, o.accounts, key, nil)
		refuseOpen("one missing fixed carrier terminal record")
		require.NoError(t, o.accounts.RevertToSnapshot(snapshot))
	}
	bootstrapTransition, err := control.bootstrap.transition(token)
	require.NoError(t, err)
	canonical := []convergenceTransition{bootstrapTransition}
	for _, phase := range []string{setupReadinessPhase, SetupPreSealAdminPhase, "SETUP_SEALED", setupQuiescencePhase} {
		tr, e := w.origin.transitionToCome(token, 1, w.ceb.hash, phase)
		require.NoError(t, e)
		canonical = append(canonical, tr)
	}
	for _, tr := range canonical {
		key, _, e := w.records.encode(tr)
		require.NoError(t, e)
		snapshot := o.accounts.JournalLen()
		sp238Put(t, o.accounts, key, nil)
		refuseOpen("one missing canonical phase record despite terminal funding")
		require.NoError(t, o.accounts.RevertToSnapshot(snapshot))
	}
	if afterInputsReady != nil {
		afterInputsReady(o, historical, refuseOpen)
	}
	output, err = o.run(o.ops.Open, issuer, open, profile.PhaseAcknowledgementGas)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Len(t, sp232Transfers(output), 3)
	require.Equal(t, sp238SLifecycle(string(token), 1, "OPEN"), o.lifecycle())
	o.commit()
	o.refused("second open", o.ops.Open, issuer, open)
	f1OpenDeliveryCompletion(t, o, readyCalls, adminCalls, sealCalls, qCalls, sp232Transfers(output), installLocal, profile.PhaseAcknowledgementGas, beforeOpen, observe...)
}

// The architecture opens meta first; each independently finalized shard
// receipt and each carrier outcome is needed for separate OPEN completion.
func f1OpenDeliveryCompletion(t *testing.T, o *sp238SOps, readyCalls, adminCalls, sealCalls, qCalls, openCalls []vmcommon.OutputTransfer, installLocal func(*sp238SSetupShard, *SetupShard), gas uint64, beforeOpen func(*sp238SOps, *sp238SSetupShard), observe ...func(*sp238SOps, []*sp238SSetupShard)) {
	t.Helper()
	w, token := o.m, o.i.token
	register := func() {
		w.origin.openEvidenceRequired = true
		source, check, err := w.origin.Phase("OPEN")
		require.NoError(t, err)
		require.NoError(t, w.presenter.SetPhase(ConvergenceFamilySetup, "OPEN", source, check))
	}
	register()
	tr, err := w.origin.transition(token, "OPEN")
	require.NoError(t, err)
	_, binding, err := w.records.encode(tr)
	require.NoError(t, err)
	ackKey := sp238SItemKey(convergenceAckPrefix, binding)
	receiptKey := append([]byte(lifecycleSealAckPrefix), qualRecordFrame(token, []byte("OPEN"))...)
	verify := func() error { return w.origin.VerifyOpenControlCompletion(token, 1, w.ceb.hash) }
	w.refused("no OPEN applications", verify)
	drivers := sp238SDriversOver(t, w.origin, o.accounts)
	redriven, _, err := drivers.Drive(sp238SDrive("DRWARedriveLifecycleSeal", token, []byte{0, 0, 0, 2}), gas)
	require.NoError(t, err)
	require.Len(t, sp232Transfers(redriven), 1)
	require.Equal(t, openCalls[2].Data, sp232Transfers(redriven)[0].Data)
	o.commit()
	f1Q8bEncodingFaults(t, w, func() error {
		snapshot := o.accounts.JournalLen()
		_, _, e := drivers.Drive(sp238SDrive("DRWARedriveLifecycleSeal", token, []byte{0, 0, 0, 2}), gas)
		if e == nil {
			// Successful redrive reserves another attempt; undo only that
			// positive control. All failed attempts must be read-only.
			require.NoError(t, o.accounts.RevertToSnapshot(snapshot))
		}
		return e
	})
	openedShards := make([]*sp238SSetupShard, 0, 3)
	openNonce := uint64(44)
	if w.nativeRoleHistory {
		openNonce++
	}
	for id := uint32(0); id < 3; id++ {
		s := w.shard(id, openNonce, func(s *sp238SSetupShard) {
			owner := o.setupShardWithQuiescence(s)
			installLocal(s, owner)
			seal := s.sealOwner(owner)
			seal.RequireOpenControlEvidence()
			s.deliver(owner.Function(), readyCalls[id])
			if w.nativeRoleHistory {
				role := []byte(core.ESDTRoleLocalMint)
				if core.ESDTType(w.ceb.body.tokenType).String() != core.FungibleESDT {
					role = []byte(core.ESDTRoleNFTCreate)
				}
				x55C2JApplyNativeAdmin(t, o, s, owner, role, w.nativeAdmin)
			}
			s.deliver(owner.Function(), adminCalls[id])
			s.deliver(seal.Function(), sealCalls[id])
			s.deliver(owner.Function(), qCalls[id])
			root, journal := qualSP224State(t, s.node.store)
			require.Error(t, func() error { _, e := seal.Apply(token, 1, "OPEN", nil); return e }())
			after, afterJournal := qualSP224State(t, s.node.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
			if beforeOpen != nil {
				beforeOpen(o, s)
			}
			s.deliver(seal.Function(), openCalls[id])
			root, journal = qualSP224State(t, s.node.store)
			applied, e := seal.Apply(token, 1, "OPEN", binding)
			require.NoError(t, e)
			require.False(t, applied)
			after, afterJournal = qualSP224State(t, s.node.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
		openedShards = append(openedShards, s)
		if id != 2 {
			_, result, e := w.gate.Outcome(sp237Callback(id, s.outputs[4]))
			require.NoError(t, e)
			require.True(t, result.Applied)
			o.commit()
			w.refused("callback without canonical application", verify)
		}
		w.refused("OPEN ACK without independent receipt", func() error {
			return w.present("OPEN", s, ackKey, nil)
		})
		if id == 0 {
			_, check, e := w.origin.Phase("OPEN")
			require.NoError(t, e)
			header, value := []byte("fixture-shard-header"), s.node.value(receiptKey)
			f1Q8bEncodingFaults(t, w, func() error {
				_, e := check.verifyPhaseAcknowledgement(token, binding, id, header,
					func(key, _ []byte) ([]byte, []byte, error) {
						require.Equal(t, receiptKey, key)
						return header, value, nil
					}, [][]byte{[]byte("fixture-item")})
				return e
			})
		}
		require.NoError(t, w.present("OPEN", s, ackKey, [][]byte{s.evidence(t, receiptKey)}))
		o.commit()
		w.refused("one outstanding OPEN target or callback", verify)
		if id == 1 {
			// New owners over the same committed native store: no receipt
			// or funding observation can depend on process memory.
			gate, e := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: o.accounts, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
			require.NoError(t, e)
			require.NoError(t, gate.InstallCEBDecoder())
			oldOps := o.ops
			w.build(gate, o.accounts)
			w.origin.RequirePreSealAdminPhase()
			if native, ok := oldOps.admin.(*SetupAdminState); ok {
				adminArgs := native.args
				adminArgs.Evidence = nil
				effects, e := NewOpenEffects(ArgsOpenEffects{Accounts: o.accounts, Hasher: w.meta.hasher, Marshaller: w.origin.codec.marshaller, RecordBytes: 4096})
				require.NoError(t, e)
				adminArgs.OpenEffects = effects.Read
				admin, e := NewSetupAdminState(adminArgs)
				require.NoError(t, e)
				_, e = NewSetupNativePreSealFence(w.origin, admin, effects)
				require.NoError(t, e)
			} else {
				require.NoError(t, w.origin.SetPreSealAdminFence(&f1PreSealSource{}))
			}
			// The restart rebinds exactly the same inventory owner interfaces,
			// over their original native store; no detached empty fallback.
			args := oldOps.args
			args.Origin = w.origin
			o.ops, e = NewSetupOperations(args)
			require.NoError(t, e)
			o.ops.RequirePreOpenInventory()
			// These readers are stateless over the same committed store.
			// Reconstruct the control owner with the new setup owner.
			old := oldOps.control
			reg, e := NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: o.accounts, Marshaller: w.origin.codec.marshaller, Hasher: w.meta.hasher, Block: w.meta.block, Funding: w.funding, Gas: func() uint64 { return 0 }, Shards: 3, Limits: w.meta.limits, RecordBytes: 4096})
			require.NoError(t, e)
			boot, e := NewBootstrapStateOrigin(ArgsBootstrapStateOrigin{Phase: old.bootstrap, Funding: w.funding, Members: reg, Readiness: &sp238Readiness{}})
			require.NoError(t, e)
			activation, e := NewActivationStateOrigin(old.bootstrap, w.funding)
			require.NoError(t, e)
			controlled, e := NewSetupControlCompletion(reg, boot, activation, w.origin)
			require.NoError(t, e)
			require.NoError(t, o.ops.SetControlCompletion(controlled))
			owners := *oldOps.preOpenOwners
			if _, nativeValue := owners.Value.(*nativePreOpenValueHistory); nativeValue {
				owners.Value = &nativePreOpenValueHistory{origin: w.origin, effects: o.effects}
			}
			require.NoError(t, o.ops.SetPreOpenEffectOwners(owners))
			register()
			w.refused("third target is still missing after restart", verify)
		}
		if id == 2 {
			_, result, e := w.gate.Outcome(sp237Callback(id, s.outputs[4]))
			require.NoError(t, e)
			require.True(t, result.Applied)
			o.commit()
		}
	}
	require.NoError(t, verify())
	installed := w.origin.openInventory
	w.origin.openInventory = nil
	w.refused("missing inventory after completed control", verify)
	w.origin.openInventory = installed
	if h, ok := o.ops.preOpenOwners.Emergency.(*emergencyReplication); ok {
		subject := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
		key, entry, e := h.history(subject, 1)
		require.NoError(t, e)
		clear(entry.proofs[0:32])
		raw, e := h.funding.codec.frame(entry.raw, entry.proofs)
		require.NoError(t, e)
		snap := o.accounts.JournalLen()
		sp238Put(t, o.accounts, key, raw)
		w.refused("historical native target missing after completed control", verify)
		require.NoError(t, o.accounts.RevertToSnapshot(snap))
		require.NoError(t, verify())
	}
	w.refused("invalid OPEN token", func() error { return w.origin.VerifyOpenControlCompletion([]byte("invalid"), 1, w.ceb.hash) })
	w.origin.openEvidenceRequired = false
	w.refused("uninstalled OPEN completion observer", verify)
	w.origin.openEvidenceRequired = true
	var noOrigin *SetupOrigin
	require.Error(t, noOrigin.VerifyOpenControlCompletion(token, 1, w.ceb.hash))
	w.refused("wrong OPEN epoch", func() error { return w.origin.VerifyOpenControlCompletion(token, 2, w.ceb.hash) })
	w.refused("wrong OPEN hash", func() error { return w.origin.VerifyOpenControlCompletion(token, 1, []byte("wrong")) })
	f1ReadFaults(t, w.meta.store, verify)
	// Observers of the successor route receive the exact stores only after
	// every OPEN application and retained outcome has been verified.
	for _, inspect := range observe {
		inspect(o, openedShards)
	}
}

// Visit each native encoding fault once without replacing any canonical reader.
func f1Q8bEncodingFaults(t *testing.T, w *sp238SSetupMeta, run func() error) {
	t.Helper()
	codec := w.origin.codec
	native := codec.marshaller
	fault := &sp237Marshaller{Marshalizer: native}
	codec.marshaller = fault
	defer func() { codec.marshaller = native }()
	for at := 1; ; at++ {
		require.Less(t, at, 200)
		fault.at, fault.calls, fault.hit = at, 0, false
		root, journal := w.state()
		err := run()
		after, afterJournal := w.state()
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		if !fault.hit {
			require.NoError(t, err)
			break
		}
		require.Error(t, err)
	}
}

type f1Q8bEffectReader struct {
	inventory *SetupOriginEffectInventory
	err       error
}

func (r *f1Q8bEffectReader) IsInterfaceNil() bool { return r == nil }
func (r *f1Q8bEffectReader) ReadPreOpenEffectInventory([]byte, uint64, []byte) (*SetupOriginEffectInventory, error) {
	return r.inventory, r.err
}
func f1Q8bOriginFixture(token, hash []byte) *SetupOriginEffectInventory {
	proof := bytes.Repeat([]byte{7}, len(hash))
	return &SetupOriginEffectInventory{Token: token, CEBHash: hash, CompleteProof: proof, Epoch: 1,
		Effects: []SetupOriginTerminalEffect{{Identity: proof, Targets: []uint32{0, 1, 2}, TerminalProofs: [][]byte{proof, proof, proof}}}}
}
func f1Q8bBootstrapHistory(t *testing.T, w *sp238SSetupMeta, control *SetupControlCompletion) {
	t.Helper()
	require.NoError(t, w.host.SetFamilyOwner(ConvergenceFamilyBootstrap, control.bootstrap))
	transition, err := control.bootstrap.transition(w.token())
	require.NoError(t, err)
	require.NoError(t, w.records.create(transition))
	w.meta.records = w.records
	_, binding, err := w.records.encode(transition)
	require.NoError(t, err)
	for _, ack := range sp223Acks(t, 43, binding) {
		require.NoError(t, w.meta.deliver(transition, ack))
	}
	require.NoError(t, w.records.complete(transition))
	_, err = w.meta.store.Commit()
	require.NoError(t, err)
}

func TestQualF1Q8bOriginInventoryShape(t *testing.T) {
	token, hash := []byte("TOKEN-abcdef"), bytes.Repeat([]byte{1}, 32)
	for name, alter := range map[string]func(*SetupOriginEffectInventory){
		"unknown effects":    func(i *SetupOriginEffectInventory) { i.Effects = nil },
		"wrong epoch":        func(i *SetupOriginEffectInventory) { i.Epoch++ },
		"wrong token":        func(i *SetupOriginEffectInventory) { i.Token = []byte("OTHER-abcdef") },
		"wrong hash":         func(i *SetupOriginEffectInventory) { i.CEBHash = []byte("wrong") },
		"no complete proof":  func(i *SetupOriginEffectInventory) { i.CompleteProof = nil },
		"no identity":        func(i *SetupOriginEffectInventory) { i.Effects[0].Identity = nil },
		"duplicate effect":   func(i *SetupOriginEffectInventory) { i.Effects = append(i.Effects, i.Effects[0]) },
		"no targets":         func(i *SetupOriginEffectInventory) { i.Effects[0].Targets = nil },
		"missing proof":      func(i *SetupOriginEffectInventory) { i.Effects[0].TerminalProofs = nil },
		"unknown target":     func(i *SetupOriginEffectInventory) { i.Effects[0].Targets[2] = 3 },
		"duplicate target":   func(i *SetupOriginEffectInventory) { i.Effects[0].Targets[2] = 1 },
		"bad terminal proof": func(i *SetupOriginEffectInventory) { i.Effects[0].TerminalProofs[2] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			item := f1Q8bOriginFixture(token, hash)
			alter(item)
			require.False(t, validSetupOriginInventory(item, token, 1, hash, 3))
		})
	}
	require.False(t, validSetupOriginInventory(nil, token, 1, hash, 3))
	item := f1Q8bOriginFixture(token, hash)
	require.True(t, validSetupOriginInventory(item, token, 1, hash, 3))
	item.Effects = []SetupOriginTerminalEffect{}
	require.True(t, validSetupOriginInventory(item, token, 1, hash, 3))
}
