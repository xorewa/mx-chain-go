package processing

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Compare the actual ordinary issuance entry forms at the paired native
// factory processors. Every call must succeed in both worlds, not merely
// return the same code. Native record and complete query readbacks are
// checked after each issue. No regulated registration or operation occurs.
func TestF5OrdinaryNativeIssuerFamilyEquivalence(t *testing.T) {
	for _, cleanup := range []bool{false, true} {
		t.Run(fmt.Sprintf("cleanup_%t", cleanup), func(t *testing.T) {
			f5OrdinaryIssuerFamilyEquivalence(t, cleanup)
		})
	}
}

func f5OrdinaryIssuerFamilyEquivalence(t *testing.T, cleanup bool) {
	nativeFlags, enabledFlags := qualLanetP43Flags(), qualLanetP43Flags()
	if cleanup {
		nativeFlags.AddActiveFlags(common.ESDTMetadataContinuousCleanupFlag)
		enabledFlags.AddActiveFlags(common.ESDTMetadataContinuousCleanupFlag)
	}
	native := qualLanetP43MetaNodeWith(t, false, qualSP225GenesisStore(t, qualSP225Regulated), nativeFlags)
	enabled := qualLanetP43MetaNodeWith(t, true, qualSP225GenesisStore(t, qualSP225Regulated), enabledFlags)
	require.Nil(t, native.owner)
	require.NoError(t, enabled.owner.BeginExecution())
	start, err := native.user.RootHash()
	require.NoError(t, err)
	enabledStart, err := enabled.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, start, enabledStart)

	nativeTx, nativeOut := qualLanetP43MetaTxs(t, native)
	enabledTx, enabledOut := qualLanetP43MetaTxs(t, enabled)
	nativeReader, err := systemSmartContracts.NewDRWABurnRoleReader(native.user, native.pcf.coreData.InternalMarshalizer())
	require.NoError(t, err)
	enabledReader, err := systemSmartContracts.NewDRWABurnRoleReader(enabled.user, enabled.pcf.coreData.InternalMarshalizer())
	require.NoError(t, err)
	ordinaryOwner := bytes.Repeat([]byte{1}, 32)

	issues := qualLanetP43Issues()
	forms := []struct {
		key, family string
		allRoles    bool
	}{
		{"FNG", core.FungibleESDT, false},
		{"NFT", core.NonFungibleESDTv2, false},
		{"SFT", core.SemiFungibleESDT, false},
		{"META", core.MetaESDT, false},
		{"DYN_NFT", core.DynamicNFTESDT, false},
		{"DYN_SFT", core.DynamicSFTESDT, false},
		{"DYN_META", core.DynamicMetaESDT, false},
		{"ALL_SFT", core.SemiFungibleESDT, true},
		{"DYN_ALL_NFT", core.DynamicNFTESDT, true},
		{"DYN_ALL_SFT", core.DynamicSFTESDT, true},
		{"DYN_ALL_META", core.DynamicMetaESDT, true},
	}
	require.Len(t, issues, len(forms))
	for index, form := range forms {
		t.Run(form.key, func(t *testing.T) {
			build := issues[form.key]
			require.NotNil(t, build)
			beforeResults, beforeLogs := len(nativeOut.results), len(nativeOut.logs)
			require.Equal(t, beforeResults, len(enabledOut.results))
			require.Equal(t, beforeLogs, len(enabledOut.logs))
			input := build()
			require.Equal(t, ordinaryOwner, input.CallerAddr)
			want, err := nativeTx(qualLanetP43TxOf(input, uint64(index)))
			require.NoError(t, err)
			got, err := enabledTx(qualLanetP43TxOf(build(), uint64(index)))
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, want)
			require.Equal(t, want, got)
			require.Equal(t, nativeOut.results[beforeResults:], enabledOut.results[beforeResults:])
			require.Equal(t, nativeOut.logs[beforeLogs:], enabledOut.logs[beforeLogs:])

			token := []byte(qualLanetP43TokenFromLogs(nativeOut.logs[beforeLogs:], input.Function))
			require.NotEmpty(t, token)
			wantFamily, err := nativeReader.TokenFamily(token)
			require.NoError(t, err)
			gotFamily, err := enabledReader.TokenFamily(token)
			require.NoError(t, err)
			require.Equal(t, []byte(form.family), wantFamily)
			require.Equal(t, wantFamily, gotFamily)
			wantRecord, err := nativeReader.TokenAdminRecord(token)
			require.NoError(t, err)
			gotRecord, err := enabledReader.TokenAdminRecord(token)
			require.NoError(t, err)
			require.Equal(t, ordinaryOwner, wantRecord.Owner)
			require.Equal(t, wantFamily, wantRecord.TokenType)
			require.Equal(t, wantRecord, gotRecord)
			ordinaryRoles := 0
			for _, holder := range wantRecord.Roles {
				for _, role := range holder.Roles {
					if string(role) != vmcommon.ESDTRoleBurnForAll {
						ordinaryRoles++
					}
				}
			}
			if form.allRoles {
				require.Positive(t, ordinaryRoles)
			} else {
				require.Zero(t, ordinaryRoles)
			}
			wantBurnRole, err := nativeReader.HasBurnForAllRole(token)
			require.NoError(t, err)
			gotBurnRole, err := enabledReader.HasBurnForAllRole(token)
			require.NoError(t, err)
			require.Equal(t, cleanup, wantBurnRole)
			require.Equal(t, wantBurnRole, gotBurnRole)

			wantQuery, err := native.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", token))
			require.NoError(t, err)
			gotQuery, err := enabled.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", token))
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, wantQuery.ReturnCode)
			require.Equal(t, wantQuery, gotQuery)
		})
	}
	wantRoot, err := native.user.Commit()
	require.NoError(t, err)
	gotRoot, err := enabled.user.Commit()
	require.NoError(t, err)
	_, err = enabled.peer.Commit()
	require.NoError(t, err)
	require.NotEqual(t, start, wantRoot)
	require.Equal(t, wantRoot, gotRoot)
	require.NoError(t, enabled.owner.Committed())
}
