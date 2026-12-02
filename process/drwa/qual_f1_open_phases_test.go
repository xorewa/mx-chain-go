package drwa

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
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
func f1ReadFaults(t *testing.T, store *qualNativeStore, run func() error) {
	t.Helper()
	native := store.AccountsAdapter
	fault := &sp238FaultStore{AccountsAdapter: native, failure: errors.New("selected native read fault")}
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
		}
	}
}

func f1PendingProfile(t *testing.T) factoryCore.DRWASyntheticLifecycleInputs {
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
func f1SetupThroughOpen(t *testing.T, realHead bool) {
	profile := f1PendingProfile(t)
	o := sp238SOpsNew(t)
	w, token, issuer := o.m, o.i.token, o.i.ctx.issuer
	var head *f1EmergencyNode
	subject := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	if realHead {
		head = f1EmergencyNewOnStore(t, core.MetachainShardId, nil, qualSP227Rosters(t), w.meta.store)
		head.p.context.CEBHash = bytes.Clone(w.ceb.hash)
		b := head.n.next(false)
		require.NoError(t, head.n.begin(b))
		require.NoError(t, head.stage(head.proposal(subject, EmergencyInitialize, 0)))
		head.finalize(b)
	}
	o.ops.args.Registration.args.MaxValidity = profile.MaxCertificateValidityMilliseconds
	f1ControlFixture(t, o, nil)
	require.NoError(t, o.ops.SetAdminStateVerifier(o.admin))
	require.NoError(t, o.ops.SetOpenEffects(o.effects))
	require.NoError(t, o.ops.SetSupplyStateVerifier(w.origin))
	require.NoError(t, o.ops.SetPositionTrackingVerifier(w.origin))
	w.origin.RequirePreSealAdminPhase()
	fence := &f1PreSealSource{}
	require.NoError(t, w.origin.SetPreSealAdminFence(fence))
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
	}
	o.refused("missing admin phase", o.ops.Seal, issuer, seal)
	adminCalls, adminBinding := openPhase(SetupPreSealAdminPhase)
	local := &f1PreSealSource{}
	for id := uint32(0); id < 3; id++ {
		s := w.shard(id, 42, func(s *sp238SSetupShard) {
			owner := s.setup(false)
			require.NoError(t, owner.SetPreSealAdminSource(local))
			s.deliver(owner.Function(), readyCalls[id])
			s.deliver(owner.Function(), adminCalls[id])
		})
		credit(SetupPreSealAdminPhase, s, adminBinding, setupPreSealAdminPrefix, 1)
	}
	fence.err = ErrSetupAdminState
	o.refused("admin fence no longer held", o.ops.Seal, issuer, seal)
	fence.err = nil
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
		s := w.shard(id, 43, func(s *sp238SSetupShard) {
			owner := s.setup(true)
			require.NoError(t, owner.SetPreSealAdminSource(local))
			s.deliver(owner.Function(), readyCalls[id])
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
	output, err = o.run(o.ops.Open, issuer, open, profile.PhaseAcknowledgementGas)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Len(t, sp232Transfers(output), 3)
	require.Equal(t, sp238SLifecycle(string(token), 1, "OPEN"), o.lifecycle())
	o.commit()
	o.refused("second open", o.ops.Open, issuer, open)
}
