package drwa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// Local 23E/C2 receipt correspondence only. The existing isolated setup
// fixture supplies the local control stage. No joined C2, emergency source,
// fence, admission or OPEN result is established by this readback.
func TestQualF1SP238C9LocalReceiptReconciliation(t *testing.T) {
	for _, auto := range []bool{false, true} {
		t.Run(fmt.Sprintf("autoTrie_%t", auto), func(t *testing.T) {
			f1SetupThroughOpenWithInventoryCheckTrie(t, false, []byte("preserve-and-close"), nil, nil,
				func(o *sp238SOps, _ SetupPreOpenEffectInventoryReader, _ func(string)) {
					token, hash := o.i.token, o.m.ceb.hash
					require.Equal(t, sp238SLifecycle(string(token), 1, "SETUP_SEALED"), o.lifecycle())
					require.Nil(t, o.ops.preOpenOwners)
					reader := &nativePreOpenValueHistory{origin: o.m.origin, effects: o.effects}
					var control []SetupControlEffectEvidence
					dep2C9StateUnchanged(t, o.accounts, func() {
						var err error
						control, err = o.ops.control.PreOpenControlInventory(token, 1, hash)
						require.NoError(t, err)
						require.Len(t, control, 7)
						require.Equal(t, []string{RegistryDeltaCarrierClass, BootstrapStateCarrierClass,
							ActivationStateCarrierClass, SetupPhaseCarrierClass, SetupPhaseCarrierClass,
							LifecycleSealCarrierClass, SetupPhaseCarrierClass},
							[]string{control[0].Class, control[1].Class, control[2].Class, control[3].Class,
								control[4].Class, control[5].Class, control[6].Class})
						for _, receipt := range control {
							require.Equal(t, []uint32{0, 1, 2}, receipt.Targets)
							require.Len(t, receipt.ApplicationCommitment, 32)
						}
						require.Equal(t, "SetupOrigin", control[3].Origin)
						require.Equal(t, "SetupOrigin", control[6].Origin)
						require.Equal(t, control[2].ApplicationCommitment, control[3].ApplicationCommitment)
					})
					dep2C9StateUnchanged(t, o.accounts, func() {
						count, root, err := o.effects.Read(token)
						require.NoError(t, err)
						require.Zero(t, count)
						require.Equal(t, common.EmptyTrieHash, root)
					})
					// Independent framing/hash of the two control receipt commitments:
					// readiness (index 3), then quiescence (index 6).
					want := &SetupOriginEffectInventory{
						Token: bytes.Clone(token), Epoch: 1, CEBHash: bytes.Clone(hash),
						CompleteProof: qualA38Hash(qualRecordFrame([]byte("DRWA/VALUE_HISTORY/PRE_OPEN/v1"),
							token, binary.BigEndian.AppendUint64(nil, 1), hash,
							binary.BigEndian.AppendUint32(nil, 3), binary.BigEndian.AppendUint64(nil, 0),
							control[3].ApplicationCommitment, control[6].ApplicationCommitment)),
						Effects: []SetupOriginTerminalEffect{},
					}
					dep2C9StateUnchanged(t, o.accounts, func() {
						got, err := reader.ReadPreOpenEffectInventory(token, 1, hash)
						require.NoError(t, err)
						require.Equal(t, want, got)
					})
					dep2C9StateUnchanged(t, o.accounts, func() {
						got, err := reader.ReadPreOpenEffectInventory(token, 2, hash)
						require.Equal(t, errSetupControlCompletion, err)
						require.Nil(t, got)
					})
					dep2C9StateUnchanged(t, o.accounts, func() {
						got, err := reader.ReadPreOpenEffectInventory(token, 1, hash)
						require.NoError(t, err)
						require.Equal(t, want, got)
					})
					require.Nil(t, o.ops.preOpenOwners)
				}, auto)
		})
	}
}
