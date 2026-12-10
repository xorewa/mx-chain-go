package processing

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// TEST ONLY reader. It is a detached inventory, which the classified setup
// must never accept in place of the registered native emergency history.
type qualClaudeF0926EDetachedInventory struct{ asked int }

func (r *qualClaudeF0926EDetachedInventory) IsInterfaceNil() bool { return r == nil }
func (r *qualClaudeF0926EDetachedInventory) ReadPreOpenEffectInventory([]byte, uint64, []byte) (*drwa.SetupOriginEffectInventory, error) {
	r.asked++
	return &drwa.SetupOriginEffectInventory{}, nil
}

// F09 26E (SP2-54): the classified metachain factory binds its setup owner
// to the original finality importer's emergency class registry
// (drwaSetup.go, BindNativeSetupEmergency). The factory registers no native
// emergency class here, so the binding installs no history: the pre-OPEN
// inventory stays uninstalled and no detached emergency reader is accepted.
// The installed source authority itself remains open (no policy, authority,
// price or profile is supplied); this pins the fail-closed binding only.
func TestQualClaudeF0926EFactoryMetaEmergencyBindingFailsClosed(t *testing.T) {
	const notComplete = "DRWA setup control carrier not complete"
	t.Run("classified", func(t *testing.T) {
		node := qualSP238IngressNode(t, true)
		node.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100}
		require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
		owners := qualSP238Owners(t, node)
		limits := &node.pcf.drwaInitialProgrammeStartup.Limits
		limits.FieldBytes, limits.RoleBytes, limits.Members = 2048, 64, 8
		qualSP238BindBootstrapReadiness(t, node, owners)
		require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, owners))
		node.pcf.drwaActivationInputs = &drwaActivationInputs{synthetic: true, gas: 1}
		require.NoError(t, node.pcf.installDRWASetupOperations(node.owner, owners))
		ops := node.pcf.drwaSetupOperations
		require.NotNil(t, ops)

		admin := owners.DRWAAdminEffects()
		require.NotNil(t, admin)
		detached := &qualClaudeF0926EDetachedInventory{}
		all := drwa.SetupPreOpenEffectOwners{Administrative: admin, Value: detached, Emergency: detached}
		// Read-only observation of the installed owner's binding fields.
		// No test-only setter or replacement owner is used.
		bindingUnchanged := func() {
			t.Helper()
			require.Same(t, ops, node.pcf.drwaSetupOperations)
			fields := reflect.ValueOf(ops).Elem()
			for _, name := range []string{"preOpenOwners", "nativeEmergencyHistory", "emergency"} {
				require.True(t, fields.FieldByName(name).IsNil(), name)
			}
			require.True(t, fields.FieldByName("preOpenInventoryRequired").Bool())
			require.True(t, fields.FieldByName("nativeOpenOwnersRequired").Bool())
			require.Zero(t, detached.asked)
		}
		unchanged := func(run func()) {
			t.Helper()
			root, err := node.user.RootHash()
			require.NoError(t, err)
			root = bytes.Clone(root)
			journal := node.user.JournalLen()
			bindingUnchanged()
			run()
			after, err := node.user.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, node.user.JournalLen())
			bindingUnchanged()
		}
		unchanged(func() {
			require.EqualError(t, ops.SetPreOpenEffectOwners(all), notComplete)
		})
		unchanged(func() {
			require.EqualError(t, ops.BindNativePreOpenValueInventory(detached), notComplete)
		})
		unchanged(func() {
			require.ErrorIs(t, ops.SetEmergencyHead(&qualSP238SEmergencyStub{}), drwa.ErrSetupTransition)
		})
		require.Zero(t, detached.asked)
	})
}
