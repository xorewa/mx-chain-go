package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Reuse the existing measured input frontiers; measure the raw execution
// again rather than changing any fixture or production price. These are
// tested synthetic maximum-input configurations, not all-state/real-payer
// admission guarantees.
func s11MaximumSeal(t *testing.T, plan string) {
	sp238SealMaximumTokens(t, sp238SealMaximumConfig.token)
	c := sp238SealFilled(t, plan, sp238SealMaximumConfig)
	w := sp238SSetupMetaWith(c)(t, plan)
	require.Len(t, w.ceb.raw, sp238SealGenesisBound)
	require.Len(t, w.ceb.references, 58)
	token := w.token()
	m := s11Measure{t, LifecycleSealCarrierClass, "maximum/" + plan}
	qualRecordPut(t, w.meta.store, sp238SLifecycleKey(c.token), sp238SLifecycle(c.token, 1, "SETUP_SEALED"))
	_, e := w.meta.store.Commit()
	require.NoError(t, e)
	binding := sp238SSealBinding(t, w.ceb)
	budget := sp279Total(sp238SPrices[LifecycleSealCarrierClass], 3)
	redriveBudget := sp279Total(sp238SPrices[LifecycleSealCarrierClass], 1)
	require.LessOrEqual(t, budget, sp238MaxGasLimitPerTx)
	out := m.run(w.meta.store, "source", "LifecycleSealOrigin.Replicate", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		v := &vmcommon.VMOutput{}
		left, e := w.gate.Replicate(v, token, 1, "SETUP_SEALED", binding, budget)
		m.gas("source-reservation", budget, left)
		return v, e
	})
	legs := sp232Transfers(out)
	require.Len(t, legs, 3)
	redrive := m.run(w.meta.store, "redrive", "LifecycleSealOrigin.Redrive", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		v := &vmcommon.VMOutput{}
		left, e := w.gate.Redrive(v, token, 1, "SETUP_SEALED", binding, 1, redriveBudget)
		m.gas("source-reservation", redriveBudget, left)
		return v, e
	})
	require.Len(t, sp232Transfers(redrive), 1)
	require.Equal(t, legs[1].Data, sp232Transfers(redrive)[0].Data)
	m.persist(w.meta.store, "source-and-redrive", core.MetachainShardId, func() error { _, e := w.meta.store.Commit(); return e })
	activated, _, _ := sp238SMeta(t, plan, qualContainmentAddress)
	for id := uint32(0); id < 3; id++ {
		node := sp238SShard(t, id, w.ceb, sp238SActivation(activated))
		sp238SMadeReady(t, node, w.ceb)
		_, e := node.store.Commit()
		require.NoError(t, e)
		mar, h := &marshal.GogoProtoMarshalizer{}, sp238SCodec(t, node.store).hasher
		effects, e := NewOpenEffects(ArgsOpenEffects{Accounts: node.store, Marshaller: mar, Hasher: h, RecordBytes: 4096})
		require.NoError(t, e)
		setup, e := NewSetupShard(ArgsSetupShard{Accounts: node.store, Marshaller: mar, Hasher: h, Coordinator: node.coord, RecordBytes: 4096, AmountBytes: 32, Dependencies: node.gate, Effects: effects})
		require.NoError(t, e)
		seal := sp238SSealOwner(t, node, setup)
		in := sp232Input(t, registryDeltaSystemAddress(id), legs[id], "seal result hash")
		answer := m.delivery(node.store, id, "LifecycleSeal.Function+SetupShard readiness", in.GasProvided, func() (*vmcommon.VMOutput, error) { return seal.Function().ProcessBuiltinFunction(nil, nil, in) })
		require.Equal(t, sp238SLifecycle(c.token, 1, "SETUP_SEALED"), node.value(sp238SLifecycleKey(c.token)))
		m.persist(node.store, "destination-batch", id, nil)
		m.state(w.meta.store, fmt.Sprintf("completion/leg-%d", id), "LifecycleSealOrigin.Outcome", core.MetachainShardId, false, func() error {
			cb := sp237Callback(id, answer)
			outcome, res, e := w.gate.Outcome(cb)
			require.NoError(t, e)
			require.NotNil(t, outcome)
			require.True(t, res.Applied)
			require.Equal(t, id == 2, res.Terminal)
			m.gas("callback-completion", cb.GasProvided, res.Remaining)
			return nil
		})
	}
	m.persist(w.meta.store, "completion-batch", core.MetachainShardId, nil)
}

func s11MaximumAdmin(t *testing.T) {
	w := sp238EAdminConfigured(t, "ABCDEFGHIJ-0a1b2c", core.DynamicSFTESDT, bytes.Repeat([]byte{0xd0}, 32))
	w.acknowledgeMember(0, 1, 2)
	token := []byte(sp232Token)
	require.Len(t, token, 17)
	require.Len(t, sp232Domain, 32)
	require.Len(t, core.DynamicSFTESDT, 23)
	m := s11Measure{t, AdminEffectCarrierClass, "maximum-readiness-two-effects"}
	const available = uint64(1 << 20)
	out := m.run(w.meta.store, "source-combined", "RegistrationDrivers.Drive (readiness)", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
		v, left, e := w.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, token), available)
		m.gas("source-reservation", available, left)
		return v, e
	})
	legs := sp232Transfers(out)
	require.Len(t, legs, 6)
	ids, e := w.readiness.Effects(token)
	require.NoError(t, e)
	require.Len(t, ids, 2)
	for effect, kind := range []string{"type", "burn-normalisation"} {
		effectMeter := s11Measure{t, AdminEffectCarrierClass, "maximum-readiness/" + kind}
		redrive := effectMeter.run(w.meta.store, "redrive", "AdminEffects.Redrive", core.MetachainShardId, false, func() (*vmcommon.VMOutput, error) {
			v := &vmcommon.VMOutput{}
			left, e := w.effects.Redrive(v, ids[effect], 1, available)
			effectMeter.gas("source-reservation", available, left)
			return v, e
		})
		require.Len(t, sp232Transfers(redrive), 1)
		require.Equal(t, legs[3*effect+1].Data, sp232Transfers(redrive)[0].Data)
		for id := uint32(0); id < 3; id++ {
			s := w.shards[id]
			leg := legs[3*effect+int(id)]
			answer := effectMeter.delivery(s.store, id, "AdminEffectFunction.ProcessBuiltinFunction", leg.GasLimit, func() (*vmcommon.VMOutput, error) { return s.deliver(leg) })
			require.Equal(t, [][]byte{[]byte(AdminEffectFunctionName), ids[effect], w.envelope(leg).legID}, answer.ReturnData)
			effectMeter.state(w.meta.store, fmt.Sprintf("answer/leg-%d", id), "AdminEffects.Answer", core.MetachainShardId, true, func() error {
				cb := sp238EAnswer(id, answer.GasRemaining, answer.ReturnData...)
				used, e := w.effects.Answer(cb)
				require.NoError(t, e)
				require.Equal(t, sp232Price().Success, used)
				effectMeter.gas("answer-reported-work", cb.GasProvided, cb.GasProvided-used)
				return nil
			})
			effectMeter.persist(s.store, "destination-batch", id, func() error { s.settle(); return nil })
			binding, e := NewRegistrationBindingSource(s.store, &marshal.GogoProtoMarshalizer{}, s.f.reader.accounts.args.Hasher, 4096)
			require.NoError(t, e)
			fn, args := vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll, [][]byte{token}
			if effect == 0 {
				fn, args = core.ESDTSetTokenType, [][]byte{token, []byte(core.DynamicSFTESDT)}
			}
			effectMeter.state(s.store, "native-binding-read", "RegistrationBindingSource.VerifyAdminEffect", id, true, func() error {
				return binding.VerifyAdminEffect(AdminEffect{Operation: "DRWAApplyTokenAdmin", Binding: "PREPARED_CEB", Epoch: 1, TokenID: token, TokenType: []byte(core.DynamicSFTESDT), Function: fn, Arguments: args, Target: core.SystemAccountAddress})
			})
			proof := w.evidence(s, ids[effect], id)
			effectMeter.state(w.meta.store, fmt.Sprintf("completion/leg-%d", id), "RegistrationDrivers.Drive (admin acknowledgement)", core.MetachainShardId, false, func() error {
				effectMeter.proof("canonical-acknowledgement", proof)
				_, left, e := w.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, ids[effect], sp238Index(id), proof), available)
				effectMeter.gas("driver-completion", available, left)
				return e
			})
		}
	}
	require.NoError(t, w.readiness.Verify(token))
	m.persist(w.meta.store, "two-effect-completions", core.MetachainShardId, nil)
}

func TestQualDefectsS11NativeResourceMaxima(t *testing.T) {
	cases := []struct {
		name string
		run  func(*testing.T)
	}{
		{"RegistryDelta", func(t *testing.T) { s11RegistryWith(t, "ABCDEFGHIJ-0a1b2c", core.DynamicSFTESDT, true) }},
		{"AdminEffect-readiness", s11MaximumAdmin},
		{"BootstrapState", func(t *testing.T) {
			c, length := sp238MaximumChain(t, sp238BootstrapMaximumPrice)
			require.Equal(t, 3972, length)
			require.Len(t, c.meta.value(registrationAssociationPrefix+string(c.token)), 4096)
			require.LessOrEqual(t, sp279Total(sp238BootstrapMaximumPrice, 3), sp238MaxGasLimitPerTx)
			s11BootstrapWorld(t, c, "record-size-maximum")
		}},
	}
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		cases = append(cases, struct {
			name string
			run  func(*testing.T)
		}{"LifecycleSeal/" + plan, func(t *testing.T) { s11MaximumSeal(t, plan) }})
		cases = append(cases, struct {
			name string
			run  func(*testing.T)
		}{"SetupPhase/" + plan, func(t *testing.T) {
			last := sp238SRetentionFrontier[len(sp238SRetentionFrontier)-1]
			cfg := sp238SFrontierConfig(t, last.extraRefs, last.materialBytes)
			sp238SealMaximumTokens(t, cfg.token)
			w := sp238SSetupMetaWith(cfg)(t, plan)
			require.Len(t, w.ceb.references, 58)
			require.Len(t, w.ceb.raw, sp238SealGenesisBound)
			s11SetupWorld(t, plan, "maximum/"+plan, w)
		}})
	}
	for _, balanced := range []bool{false, true} {
		for _, c := range cases {
			t.Run(fmt.Sprintf("%s/balanced=%t", c.name, balanced), func(t *testing.T) {
				g := &s11Geometry{balanced: balanced, resources: &s11Resources{backings: make(map[*testscommon.MemDbMock]struct{})}}
				s11Geometries.Store(t, g)
				defer s11Geometries.Delete(t)
				c.run(t)
				require.GreaterOrEqual(t, g.builds, 4)
				t.Logf("S11_GEOMETRY\t%s\t%t\t%d", c.name, balanced, g.builds)
			})
		}
	}
}
