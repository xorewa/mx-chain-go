package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
)

// The setup half attests a shard's SupplyState and PositionTrackingState when
// the shard applies the seal, and the open reads that attestation. It is the
// state at the open only if nothing can change the two records on a sealed
// shard. Three writers of them exist beside the setup initialization; the
// tests of this file measure each on a shard whose record is SETUP_SEALED.

// sp238SReadySource is a setup-readiness source that answers yes.
type sp238SReadySource struct{}

func (*sp238SReadySource) VerifySetupReadiness([]byte, uint64) error { return nil }
func (*sp238SReadySource) SealStateItem([]byte, uint64, []byte) ([]byte, []byte, error) {
	return []byte(setupSealStatePrefix + "k"), []byte("v"), nil
}
func (*sp238SReadySource) IsInterfaceNil() bool { return false }

// sp238SShardPhase plants, as test prestate, this shard's lifecycle record.
func sp238SShardPhase(w *sp235World, epoch uint64, phase string) {
	w.t.Helper()
	key := append([]byte(lifecycleRecordPrefix), qualRecordFrame(w.token)...)
	qualRecordPut(w.t, &qualNativeStore{AccountsAdapter: w.db}, key,
		qualRecordFrame(w.token, binary.BigEndian.AppendUint64(nil, epoch), []byte(phase)))
}

// The supply operation admits its effects in SETUP and in OPEN and refuses
// them in SETUP_SEALED: create, add and burn each leave nothing.
func TestQualSP238SSupplyOperationIsRefusedOnASealedShard(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235Open(t, family)
			quantity := []byte{3}
			if uniqueNonceFamily(family) {
				quantity = []byte{1}
			}

			// Control: the same calls are admitted in SETUP.
			w.lifecyclePhase("SETUP")
			w.refresh(t)
			w.applied(w.create(quantity))

			w.lifecyclePhase("SETUP_SEALED")
			w.refresh(t)
			calls := map[string]*vmcommon.ContractCallInput{"create": w.create(quantity), "burn": w.burn(sp235Nonce(1), []byte{1})}
			if !uniqueNonceFamily(family) {
				calls["add"] = w.add(sp235Nonce(1), []byte{1})
			}
			for name, input := range calls {
				err := w.unchanged("sealed: "+name, func() error { return w.supply(w.t, input, w.action, nil) })
				require.ErrorIs(t, err, errSupplyAccounting, name)
			}

			// Control: the refusal was the phase's; the same burn is admitted in OPEN.
			w.lifecyclePhase("OPEN")
			w.refresh(t)
			w.applied(w.burn(sp235Nonce(1), []byte{1}))
		})
	}
}

// A nonce family whose every created unit is burned again keeps a valid
// SupplyState: the nonce's leaf is rewritten, not removed, so the nonce root
// is not the empty root while the cumulative amount is not zero.
func TestQualSP238SSupplyRecordStaysValidAfterEveryNonceIsBurned(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235Open(t, family)
			w.lifecyclePhase("SETUP")
			w.refresh(t)
			quantity := byte(3)
			if uniqueNonceFamily(family) {
				quantity = 1
			}
			w.applied(w.create([]byte{quantity}))
			w.applied(w.burn(sp235Nonce(1), []byte{quantity}))

			// recordsSupply decodes through the record owner's validity rule.
			record := w.recordsSupply(t)
			require.Equal(t, uint64(quantity), record.accounting.cumulativeIssued.Uint64())
			require.Zero(t, record.accounting.liveSupply.Sign())
			require.Len(t, record.nonceRoot, common.HashSize)
			require.NotEqual(t, common.EmptyTrieHash, record.nonceRoot)
			leaf := w.leaf(1)
			require.NotNil(t, leaf, "the burned nonce's leaf stays")
		})
	}
}

// sp238SSealedGate gives the creator-replacement world's destination this
// shard's lifecycle seal as its gate, as the factory does, with the shard's
// lifecycle record planted at the request's CEB epoch.
func sp238SSealedGate(w *sp236World, phase string) {
	w.t.Helper()
	gate, _ := sp226Gate(w.t, w.db)
	seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: w.db, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: w.meta.meta.hasher, Shard: w.shard, Shards: w.args.ShardCoordinator.NumberOfShards(), RecordBytes: 4096,
		Dependencies: gate})
	require.NoError(w.t, err)
	require.NoError(w.t, seal.SetSetupReadiness(&sp238SReadySource{}))
	require.NoError(w.t, w.function.SetSealGate(seal))
	sp238SShardPhase(w.sp235World, 2, phase)
	w.refresh(w.t)
}

// The creator replacement rewrites the SupplyState's origin address. Through
// the destination with the shard's seal as its gate it is admitted in SETUP
// of the epoch and refused once the shard is sealed, the record
// byte-identical.
func TestQualSP238SCreatorReplacementIsRefusedOnASealedShard(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			deliver := func(phase string, gated bool) (*sp236World, []byte, vmcommon.OutputTransfer) {
				w := sp236New(t, family)
				w.applied(w.create([]byte{1}))
				if gated {
					sp238SSealedGate(w, phase)
				} else {
					sp238SShardPhase(w.sp235World, 2, phase)
					w.refresh(t)
				}
				_, legs := w.meta.open(w.handover(bytes.Clone(w.origin), w.successor, "creator replacement "+phase))
				require.Len(t, legs, 1)
				return w, w.supplyRecord(), legs[0]
			}

			// Control: in SETUP of the epoch the leg is admitted and the origin moves.
			w, record, leg := deliver("SETUP", true)
			old := bytes.Clone(w.origin)
			output, err := w.deliver(leg)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, output.ReturnCode)
			require.Equal(t, bytes.Replace(record, old, w.successor, 1), w.supplyRecord())

			// Sealed, and every later phase: refused by the seal, nothing changed.
			for _, phase := range []string{"SETUP_SEALED", "OPEN"} {
				w, record, leg = deliver(phase, true)
				asked := w.binding.calls
				err = w.refusedLeg("gated "+phase, leg)
				require.ErrorIs(t, err, ErrLifecycleSeal, phase)
				require.Equal(t, asked, w.binding.calls, "the seal refused, before the binding source was asked: "+phase)
				require.Equal(t, record, w.supplyRecord(), phase)
			}

			// Where the fence is: the destination without the gate does not
			// look at the lifecycle record. The gate is the only refusal, and
			// the factory installs it (drwaLifecycleSeal.go).
			w, record, leg = deliver("SETUP_SEALED", false)
			old = bytes.Clone(w.origin)
			output, err = w.deliver(leg)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, output.ReturnCode)
			require.Equal(t, bytes.Replace(record, old, w.successor, 1), w.supplyRecord())
		})
	}
}

// The same refusal on a shard that the real seal owner sealed: the store is
// given what the setup seal's application reads (Lane H's helper: membership,
// the lifecycle record in SETUP of epoch 2, a CEB of that epoch with its
// dependencies) and the seal call is applied through the seal's own function;
// the destination's gate is that seal owner. The setup source of the seal is
// a stub: the CEB the helper writes is the seal world's synthetic one, which
// the setup owner's local-state reader does not read; the seal-time
// attestation over real local state is shown in the setup owner's own tests.
func TestQualSP238SCreatorReplacementIsRefusedOnAShardSealedByTheSealOwner(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			build := func(sealIt bool) (*sp236World, []byte, vmcommon.OutputTransfer) {
				w := sp236New(t, family)
				w.applied(w.create([]byte{1}))
				require.Less(t, w.shard, uint32(3))
				store, hasher := &qualNativeStore{AccountsAdapter: w.db}, blake2b.NewBlake2b()
				binding := sp237SetupSealOn(t, store, hasher, string(w.token), 2)
				_, err := w.db.Commit()
				require.NoError(t, err)
				gate, _ := sp226Gate(t, w.db)
				seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: w.db, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: hasher,
					Shard: w.shard, Shards: 3, RecordBytes: 4096, Dependencies: gate})
				require.NoError(t, err)
				require.NoError(t, seal.SetSetupReadiness(&sp238SReadySource{}))
				require.NoError(t, w.function.SetSealGate(seal))
				if sealIt {
					output, callErr := seal.Function().ProcessBuiltinFunction(nil, nil, sp237Seal(w.shard, string(w.token), 2, "SETUP_SEALED", binding))
					require.NoError(t, callErr)
					require.Equal(t, vmcommon.Ok, output.ReturnCode)
					_, err = w.db.Commit()
					require.NoError(t, err)
					epoch, phase, held, phaseErr := seal.Phase(w.token)
					require.NoError(t, phaseErr)
					require.True(t, held)
					require.Equal(t, uint64(2), epoch)
					require.Equal(t, "SETUP_SEALED", phase)
				}
				_, legs := w.meta.open(w.handover(bytes.Clone(w.origin), w.successor, "creator replacement"))
				require.Len(t, legs, 1)
				return w, w.supplyRecord(), legs[0]
			}

			// Control: the same store before the seal is applied admits the leg.
			w, record, leg := build(false)
			old := bytes.Clone(w.origin)
			admitted := w.binding.calls
			output, err := w.deliver(leg)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, output.ReturnCode)
			require.Greater(t, w.binding.calls, admitted, "the seal admitted the leg and the binding source was asked")
			require.Equal(t, bytes.Replace(record, old, w.successor, 1), w.supplyRecord())

			w, record, leg = build(true)
			asked := w.binding.calls
			err = w.refusedLeg("sealed by the seal owner", leg)
			require.ErrorIs(t, err, ErrLifecycleSeal)
			require.Equal(t, asked, w.binding.calls, "refused before the binding source was asked")
			require.Equal(t, record, w.supplyRecord())
		})
	}
}
