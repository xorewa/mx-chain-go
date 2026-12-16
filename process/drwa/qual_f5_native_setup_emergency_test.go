package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A test-only coordinator read fault. Native coordinators return a stable
// shard; this fault models an inconsistent collaborator during construction,
// not a newly admitted operation.
type r24SetupCoordinatorReadFault struct {
	vmcommon.Coordinator
	calls, faultAt int
}

func (c *r24SetupCoordinatorReadFault) SelfId() uint32 {
	c.calls++
	if c.calls == c.faultAt {
		return c.NumberOfShards()
	}
	return c.Coordinator.SelfId()
}

// The original registry, funding and convergence owners are constructed on
// one native store. The policy deliberately admits no operation: this is a
// binding and ordinary missing-state refusal test, not an authority fixture.
func TestQualF5NativeSetupEmergencyOwnerBinding(t *testing.T) {
	for _, name := range []string{"unregistered", "registered", "registered native first head", "different record width", "different history owner", "coordinator read fault"} {
		registered := name != "unregistered"
		t.Run(name, func(t *testing.T) {
			n := newSP222Node(t, core.MetachainShardId, true)
			args := n.imp.args
			coord := &r24SetupCoordinatorReadFault{Coordinator: sp238SCoordinator(t, core.MetachainShardId)}
			recordBytes := args.MaxRecordBytes
			if name == "different record width" {
				recordBytes--
			}
			owner, err := NewEmergencyHeadOwner(ArgsEmergencyHeadOwner{
				Accounts: n.faults, Marshaller: n.mar, Hasher: args.Hasher, Coordinator: coord,
				RecordBytes: recordBytes, Domain: []byte("synthetic-emergency-binding-only"),
				Policy: &f1EmergencyPolicy{denied: true},
			})
			require.NoError(t, err)
			if name == "registered native first head" {
				require.NoError(t, owner.RequireNativeFirstHeadAdmission())
			}
			if registered {
				args.Classes = map[string]FinalityRecordClass{EmergencyHeadKeyPrefix: owner}
			}
			importer, err := NewFinalityImport(args)
			require.NoError(t, err)
			gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{
				Accounts: n.faults, Marshaller: n.mar, Hasher: args.Hasher, RecordBytes: args.MaxRecordBytes,
			})
			require.NoError(t, err)
			require.NoError(t, gate.InstallCEBDecoder())
			funding, err := NewCarrierFunding(ArgsCarrierFunding{
				Accounts: n.faults, Marshaller: n.mar, Hasher: args.Hasher, RecordBytes: args.MaxRecordBytes,
				Block: importer, Prices: &f1EmergencyPrice{}, Limits: sp223Ample(),
			})
			require.NoError(t, err)
			seal, err := NewLifecycleSealOrigin(ArgsLifecycleSealOrigin{
				Accounts: n.faults, Marshaller: n.mar, Hasher: args.Hasher, RecordBytes: args.MaxRecordBytes,
				Funding: funding, Dependencies: gate, Shards: coord.NumberOfShards(),
			})
			require.NoError(t, err)
			host, err := NewConvergenceHost(ArgsConvergenceHost{
				Accounts: n.faults, Records: seal.codec, Block: importer, Reader: importer.reader,
				Limits: sp223Ample(), EvidenceBytes: 4096,
				Owners: map[string]ConvergenceFamilyOwner{ConvergenceFamilySetup: seal},
			})
			require.NoError(t, err)
			origin, err := NewSetupOrigin(ArgsSetupOrigin{Seal: seal, Host: host, Funding: funding, AmountBytes: 32})
			require.NoError(t, err)
			ops := &SetupOperations{args: ArgsSetupOperations{Origin: origin}}
			ops.RequirePreOpenInventory()
			root, err := n.store.RootHash()
			require.NoError(t, err)
			journal := n.store.JournalLen()
			require.ErrorIs(t, ops.BindNativeSetupEmergency(n.imp), ErrSetupTransition, "different original block owner")
			if name == "different history owner" {
				// A real history instance already bound to a separate
				// funding object is not the setup owner's history.
				another, e := NewCarrierFunding(funding.args)
				require.NoError(t, e)
				history := &emergencyReplication{owner: owner, funding: another, reader: host}
				require.NoError(t, history.bindHistory())
			}
			if name == "coordinator read fault" {
				// Initial owner check succeeds; the importer independently
				// checks the coordinator and observes the read fault.
				coord.faultAt = coord.calls + 2
				require.ErrorIs(t, ops.BindNativeSetupEmergency(importer), ErrEmergencyHead)
				require.Nil(t, owner.importer)
				require.Nil(t, owner.history)
				require.Nil(t, ops.emergency)
				require.Nil(t, ops.nativeEmergencyHistory)
				require.Equal(t, journal, n.store.JournalLen())
				after, e := n.store.RootHash()
				require.NoError(t, e)
				require.Equal(t, root, after)
				return
			}
			if name == "different record width" || name == "different history owner" {
				require.ErrorIs(t, ops.BindNativeSetupEmergency(importer), ErrSetupTransition)
				require.Nil(t, ops.emergency)
				require.Nil(t, ops.nativeEmergencyHistory)
				require.Equal(t, journal, n.store.JournalLen())
				after, e := n.store.RootHash()
				require.NoError(t, e)
				require.Equal(t, root, after)
				return
			}
			require.NoError(t, ops.BindNativeSetupEmergency(importer))
			require.ErrorIs(t, ops.BindNativeSetupEmergency(importer), ErrSetupTransition)
			require.ErrorIs(t, ops.SetEmergencyHead(&sp238SEmergency{}), ErrSetupTransition, "no detached replacement")
			require.ErrorIs(t, ops.SetOpenFenceVerifier(&sp238SFences{}), ErrSetupOpenFence)
			fence, err := NewSetupCurrentFenceVerifier(&f1FenceReader{}, 3, 32)
			require.NoError(t, err)
			require.ErrorIs(t, ops.SetOpenFenceVerifier(fence), ErrSetupOpenFence, "no detached current root reader")
			require.Nil(t, ops.fences)
			require.Error(t, ops.BindNativePreOpenValueInventory(nil))
			require.Nil(t, ops.preOpenOwners, "complete inventory is still absent")
			if registered {
				require.Same(t, importer, owner.importer)
				require.Same(t, owner.history, ops.nativeEmergencyHistory)
				require.Same(t, funding, owner.history.funding)
				require.Same(t, host, owner.history.reader)
				require.Equal(t, name == "registered native first head", owner.history.prepaidRequired)
				require.Error(t, ops.emergency.VerifyTokenRestrictionInactive([]byte("TOKEN-abcdef")))
				_, err = owner.history.ReadPreOpenEffectInventory([]byte("TOKEN-abcdef"), 1, make([]byte, 32))
				require.Error(t, err)
			} else {
				require.Nil(t, owner.importer)
				require.Nil(t, ops.nativeEmergencyHistory)
				require.Nil(t, ops.emergency)
			}
			require.Equal(t, journal, n.store.JournalLen())
			after, err := n.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
		})
	}
}
