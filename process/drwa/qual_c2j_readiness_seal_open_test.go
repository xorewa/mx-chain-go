package drwa

import (
	"bytes"
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement
// (entry 296). The in-process shard owners write readiness, seal and
// quiescence; their native presenter credits each shard. Pending predecessor
// owners are supplied as explicit test readers. This grants no network OPEN.
func TestC2JReadinessSealOpen(t *testing.T) {
	t.Run("native phase writer and installed OPEN consumer", func(t *testing.T) {
		f1SetupThroughOpenWithInventoryCheck(t, false, []byte("preserve-and-close"), nil, nil,
			func(o *sp238SOps, _ SetupPreOpenEffectInventoryReader, refuseOpen func(string)) {
				token, hash := o.i.token, o.m.ceb.hash
				// Reconstruct the installed consumer over the committed store
				// after seal and all phase ACKs. It starts with no effect owners.
				old := o.ops
				restarted, err := NewSetupOperations(old.args)
				require.NoError(t, err)
				require.NoError(t, restarted.SetOpenEffects(old.effects))
				require.NoError(t, restarted.SetAdminStateVerifier(old.admin))
				require.NoError(t, restarted.SetSupplyStateVerifier(old.supply))
				require.NoError(t, restarted.SetPositionTrackingVerifier(old.positions))
				require.NoError(t, restarted.SetOpenFenceVerifier(old.fences))
				require.NoError(t, restarted.SetEmergencyHead(old.emergency))
				restarted.RequirePreOpenInventory()
				require.NoError(t, restarted.SetControlCompletion(old.control))
				o.ops = restarted
				refuseOpen("unbound inventory after restart")
				admin := &f1Q8bEffectReader{inventory: f1Q8bOriginFixture(token, hash)}
				value := &f1Q8bEffectReader{inventory: f1Q8bOriginFixture(token, hash)}
				emergency := &f1Q8bEffectReader{inventory: f1Q8bOriginFixture(token, hash)}
				require.NoError(t, o.ops.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{
					Administrative: admin, Value: value, Emergency: emergency,
				}))
				require.ErrorIs(t, o.ops.verifyPreOpenInventory(token, 1, hash), errSetupControlCompletion)
				refuseOpen("nonempty value inventory at first OPEN")
				value.inventory.Effects = []SetupOriginTerminalEffect{}
				value.inventory.Epoch++
				refuseOpen("stale value inventory version")
				value.inventory.Epoch--
				value.inventory.Token = []byte("OTHER-abcdef")
				refuseOpen("foreign value token")
				value.inventory.Token = bytes.Clone(token)
				value.inventory = nil
				refuseOpen("missing value inventory")
				value.inventory = f1Q8bOriginFixture(token, hash)
				value.inventory.Effects = []SetupOriginTerminalEffect{}
				require.NoError(t, o.ops.verifyPreOpenInventory(token, 1, hash))
				snapshot := o.accounts.JournalLen()
				account, key, _, err := o.effects.load(token)
				require.NoError(t, err)
				require.NoError(t, o.effects.save(account, key, token, &openEffectSet{
					count: 1, value: bytes.Repeat([]byte{1}, len(hash)),
				}))
				refuseOpen("quiescence is no longer zero")
				require.NoError(t, o.accounts.RevertToSnapshot(snapshot))
				supply := o.ops.supply
				o.ops.supply = nil
				refuseOpen("missing current supply source")
				o.ops.supply = supply
				adminState := o.ops.admin
				o.ops.admin = nil
				refuseOpen("missing current admin source")
				o.ops.admin = adminState
				fence := o.ops.fences
				o.ops.fences = nil
				refuseOpen("missing current root fence source")
				o.ops.fences = fence
				head := o.ops.emergency
				o.ops.emergency = nil
				refuseOpen("missing current emergency head")
				o.ops.emergency = head
				certificate := [][]byte{token, o.frame(o.signed("OPEN"))}
				output, err := o.run(o.ops.Open, o.i.ctx.issuer, certificate, f1PendingProfile(t).PhaseAcknowledgementGas)
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, output.ReturnCode)
				require.Equal(t, sp238SLifecycle(string(token), 1, "OPEN"), o.lifecycle())
				o.commit()
				refuseOpen("replayed OPEN")
			})
	})
	t.Run("all-shard OPEN completion", func(t *testing.T) {
		f1SetupThroughOpen(t, false)
	})
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement
// (entry 296). The native lifecycle journal is real; the prerequisite source
// is a test parameter that changes during the resource reservation callback.
func TestC2JOpenRechecksJoinedInventoryAfterReserve(t *testing.T) {
	x := qualSetupLifecycleNew(t)
	t.Cleanup(x.f.x.f.end)
	require.NoError(t, x.advance("SETUP_SEALED", "READY"))
	sealed := bytes.Clone(x.lrc(t))
	root, err := x.f.x.f.store.RootHash()
	require.NoError(t, err)
	journal := x.f.x.f.store.JournalLen()
	stale := false
	refusal := errors.New("synthetic value inventory changed during reserve")
	x.s.preCommit = func() error {
		if stale {
			return refusal
		}
		return nil
	}
	x.h.reserveHook = func() { stale = true }
	err = x.advance("OPEN", "SEALED", "QUIESCENCE")
	require.ErrorIs(t, err, refusal)
	require.Equal(t, sealed, x.lrc(t))
	after, err := x.f.x.f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, x.f.x.f.store.JournalLen())
}
