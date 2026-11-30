package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-18, the adversarial half (CASE_LIST.md, dca0d106...), O2: one block on
// an execution shard holds the setup seal of the regulated token and a
// setup-only admin leg of it (the creator replacement, which rewrites the
// SupplyState's origin), in both orders. The two are applied to the same
// store one after the other with no commit between them, as within one
// block: the leg before the seal applies and the seal then seals; the leg
// after the seal is refused by the seal and changes nothing. Worlds and
// helpers are Lane S's and Lane H's existing ones (sp236New,
// sp237SetupSealOn, sp237Seal), reused, not edited.
func TestQualSP218SSealAndASetupLegInOneBlockInBothOrders(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			type world struct {
				w       *sp236World
				seal    *LifecycleSeal
				binding []byte
				leg     vmcommon.OutputTransfer
			}
			build := func() world {
				w := sp236New(t, family)
				w.applied(w.create([]byte{1}))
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
				_, legs := w.meta.open(w.handover(bytes.Clone(w.origin), w.successor, "creator replacement in one block"))
				require.Len(t, legs, 1)
				return world{w: w, seal: seal, binding: binding, leg: legs[0]}
			}
			sealIt := func(x world) {
				output, err := x.seal.Function().ProcessBuiltinFunction(nil, nil, sp237Seal(x.w.shard, string(x.w.token), 2, "SETUP_SEALED", x.binding))
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, output.ReturnCode)
				_, phase, held, err := x.seal.Phase(x.w.token)
				require.NoError(t, err)
				require.True(t, held)
				require.Equal(t, "SETUP_SEALED", phase)
			}

			// The leg first, then the seal, nothing committed between.
			x := build()
			record, old := x.w.supplyRecord(), bytes.Clone(x.w.origin)
			output, err := x.w.deliver(x.leg)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, output.ReturnCode, "the leg before the seal applies")
			moved := bytes.Replace(record, old, x.w.successor, 1)
			require.Equal(t, moved, x.w.supplyRecord())
			sealIt(x)
			require.Equal(t, moved, x.w.supplyRecord(), "the seal keeps the leg's effect")

			// The seal first, then the leg, nothing committed between.
			x = build()
			record = x.w.supplyRecord()
			sealIt(x)
			err = x.w.refusedLeg("the leg after the seal in the same block", x.leg)
			require.ErrorIs(t, err, ErrLifecycleSeal)
			require.Equal(t, record, x.w.supplyRecord())
		})
	}
}
