package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// sp238TokenRecord reads the token's native record from the metachain ESDT
// system contract's account, as the native contract wrote it.
func sp238TokenRecord(t *testing.T, accounts state.AccountsAdapter, token []byte) *systemSmartContracts.ESDTDataV2 {
	t.Helper()
	account, err := accounts.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	raw, _, err := account.(state.UserAccountHandler).RetrieveValue(token)
	require.NoError(t, err)
	record := &systemSmartContracts.ESDTDataV2{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(record, raw))
	return record
}

// A02 (Part A L11162; L2279-2284): "The owner-selected intended value is
// canUpgrade=false". A registration through the real processor leaves the
// token's native record with Upgradable false and with exactly the manager
// properties of the retained profile: only canAddSpecialRoles true (and, for
// the creation-role families, the base creation profile's
// canTransferNFTCreateRole — a recorded open point, NOTES D-B).
func TestQualSP238A02RegisteredTokenIsNotUpgradable(t *testing.T) {
	w := sp238InstallationNew(t)
	record := sp238TokenRecord(t, w.w.store, w.token)
	require.False(t, record.Upgradable, "canUpgrade=false, as selected")
	require.True(t, record.CanAddSpecialRoles)
	for name, set := range map[string]bool{"canMint": record.Mintable, "canBurn": record.Burnable, "canPause": record.CanPause,
		"canFreeze": record.CanFreeze, "canWipe": record.CanWipe, "canChangeOwner": record.CanChangeOwner,
		"canCreateMultiShard": record.CanCreateMultiShard, "paused": record.IsPaused, "create stopped": record.NFTCreateStopped} {
		require.False(t, set, name)
	}
	require.Equal(t, ReservedManagerAddress(), record.OwnerAddress, "the permanent manager")
}

// NON-NORMATIVE EXPERIMENT (Part A L11162: "Clearly labeled non-normative
// experiments may evaluate both settings to obtain the required evidence;
// neither experiment is approval"). It approves nothing and selects nothing.
//
// The same registered token with its native record's Upgradable bit as
// registered (false) and, by a direct edit of the store that no product path
// performs, set to true. Observed for this row's own operations on the
// metachain:
//   - the installation of the programme's authority sets does not read the
//     bit: it succeeds with both settings and installs the same sets;
//   - the seal's token-admin state hash commits to the bit: a CEB whose
//     expected hash was derived for false does not match a record with true.
//
// Not evaluated here (other rows' operations do not exist on this line): the
// creator handover, supply, requalification and terminal operations that
// AR-11 (L2289-2296) requires before profile admission.
func TestQualSP238A02NonNormativeExperimentWithBothUpgradeSettings(t *testing.T) {
	type outcome struct {
		installed [][]byte
		hash      []byte
	}
	observe := func(upgradable bool) outcome {
		w := sp238InstallationNew(t)
		record := sp238TokenRecord(t, w.w.store, w.token)
		require.False(t, record.Upgradable)
		if upgradable {
			record.Upgradable = true
			raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(record)
			require.NoError(t, err)
			account, err := w.w.store.LoadAccount(core.ESDTSCAddress)
			require.NoError(t, err)
			require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(w.token, raw))
			require.NoError(t, w.w.store.SaveAccount(account))
		}
		_, err := w.owner.Install(w.token, [][]byte{w.proof(0, 0, 2, 4), w.proof(1, 0, 2, 4)}, 1500)
		require.NoError(t, err, "upgradable %v", upgradable)
		hashes, _, _, err := w.installed()
		require.NoError(t, err)

		// The admin-state hash of the record as the store now holds it.
		reader, err := systemSmartContracts.NewDRWABurnRoleReader(w.w.store, &marshal.GogoProtoMarshalizer{})
		require.NoError(t, err)
		actual, err := reader.TokenAdminRecord(w.token)
		require.NoError(t, err)
		require.Equal(t, upgradable, actual.Upgradable)
		verifier, err := NewSetupAdminState(ArgsSetupAdminState{Accounts: w.w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
			RecordBytes: 4096, Shards: 3, Reader: reader, OpenEffects: func([]byte) (uint64, []byte, error) { return 0, nil, nil }})
		require.NoError(t, err)
		bindings := sp238AdminBindings(map[string][][]byte{core.ESDTRoleSetNewURI: {bytes.Repeat([]byte{9}, 32)}}, core.ESDTRoleSetNewURI)
		hash, err := verifier.stateHash(w.token, 1, actual, bindings)
		require.NoError(t, err)
		// Written independently: the hash for the record's actual flags.
		flags := tokenAdminFlags(vm.DRWATokenAdminRecord{Upgradable: upgradable, CanAddSpecialRoles: true,
			CanTransferNFTCreateRole: actual.CanTransferNFTCreateRole})
		require.Equal(t, sp238AdminHash(w.token, 1, ReservedManagerAddress(), string(actual.TokenType), flags, bindings, 3), hash)
		return outcome{installed: hashes, hash: hash}
	}
	asSelected, experiment := observe(false), observe(true)
	require.Len(t, asSelected.installed, 2)
	require.Len(t, experiment.installed, 2, "the installation does not depend on the bit")
	require.NotEqual(t, asSelected.hash, experiment.hash, "the seal's expected state distinguishes the two settings")
}
