package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY09NeedsfixCurrentSetupRoleKeepsSelectedCEBDecoderFault(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"local", func(e error) error { return vm.DRWALocalRecordFault("selected CEB decoder", e) }, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var family, role []byte
			o := sp238SOpsNew(t, func(b *cebBody) {
				family = []byte(core.ESDTType(b.tokenType).String())
				role = []byte(core.ESDTRoleLocalMint)
				if string(family) != core.FungibleESDT {
					role = []byte(core.ESDTRoleNFTCreate)
				}
				b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{string(role): {b.supplyOrigin}}, string(role))
				b.expectedTokenAdminStateHash = bytes.Repeat([]byte{7}, 32)
			})
			target := o.m.ceb.body.supplyOrigin
			shard := sp238SCoordinator(t, core.MetachainShardId).ComputeId(target)
			o.m.shard(shard, 41, func(s *sp238SSetupShard) {
				owner := s.setup(false)
				binding, err := NewCurrentSetupRoleBinding(owner)
				require.NoError(t, err)
				effect := AdminEffect{Operation: "DRWAApplyTokenAdmin", Binding: "CURRENT_CEB", TokenID: o.i.token,
					TokenType: family, Epoch: 1, Function: core.BuiltInFunctionSetESDTRole,
					Arguments: [][]byte{o.i.token, role}, TargetShard: shard, Target: target}
				require.NoError(t, binding.VerifyAdminEffect(effect), "accepted selected CEB control")
				root, journal := qualSP224State(t, s.node.store)
				native := &marshal.GogoProtoMarshalizer{}
				saved := owner.codec.marshaller
				defer func() { owner.codec.marshaller = saved }()
				cause := errors.New("selected CEB decoder unavailable")
				reached := 0
				owner.codec.marshaller = &testscommon.MarshallerStub{
					MarshalCalled: native.Marshal,
					UnmarshalCalled: func(obj interface{}, data []byte) error {
						if bytes.Equal(data, o.m.ceb.raw) {
							reached++
							return tc.wrap(cause)
						}
						return native.Unmarshal(obj, data)
					},
				}
				err = binding.VerifyAdminEffect(effect)
				require.Equal(t, 1, reached, "selected stored CEB reached its decoder")
				require.ErrorIs(t, err, ErrSetupAdminState)
				require.ErrorIs(t, err, cause)
				require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
				after, afterJournal := qualSP224State(t, s.node.store)
				require.Equal(t, root, after)
				require.Equal(t, journal, afterJournal)
			})
		})
	}
}
