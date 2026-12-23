package processing

import (
	"encoding/binary"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// E.20.5, obligation O4, on the INSTALLED route (E20_5_MAP.md "Not covered":
// an acknowledgement carrying another token's effect id). Two regulated
// tokens on one world whose every node is factory-built (Lane H's lease and
// shard helpers, its path's steps for each token: the member's delta through
// each shard's hook and its callback through the system VM, the readiness
// opened by the driver, its six legs applied by each shard's hook, the
// shards' states finalised; Lane H's files untouched). Then, through the
// driver DRWAAcknowledgeAdminEffect on the metachain's system VM, each
// token's canonical evidence presented under the OTHER token's effect id, for
// each effect and shard: an ordinary DRWA denial, nothing written, neither
// readiness advanced; the right presentations then establish both. (The
// non-canonical item - bytes that are no canonical evidence - is refused on
// the same installed path by qualSP238HPathWith, "Before any shard state is
// final".)
func TestQualSP238AnAcknowledgementCarryingAnotherTokensEffectIsRefused(t *testing.T) {
	tokens := []string{"FRESH-abcdef", "OTHER-fedcba"}
	family := qualSP238HFamilyOf(nil)
	genesis, _ := qualSP238HGenesis(t)
	contractAccount, err := genesis.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	for _, token := range tokens {
		record, marshalErr := (&marshal.GogoProtoMarshalizer{}).Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: drwa.ReservedManagerAddress(),
			TokenName: []byte("Token"), TickerName: []byte(token[:5]), TokenType: []byte(family)})
		require.NoError(t, marshalErr)
		require.NoError(t, contractAccount.(state.UserAccountHandler).SaveKeyValue([]byte(token), record))
	}
	require.NoError(t, genesis.SaveAccount(contractAccount))
	_, err = genesis.Commit()
	require.NoError(t, err)
	lease := qualSP238HLeaseNewWithFactory(t, genesis, qualSP238HClassifiedR1(t))
	meta, owners := lease.node, lease.owners
	shards := []*qualSP222Shard{qualSP238HShardOf(t, 0), qualSP238HShardOf(t, 1), qualSP238HShardOf(t, 2)}
	for _, s := range shards {
		require.NoError(t, s.handler.BeginExecution())
	}
	identity := qualA77Identity(t)
	for _, pcf := range []*processComponentsFactory{meta.pcf, shards[0].pcf, shards[1].pcf, shards[2].pcf} {
		unit, openErr := pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(),
			identity, qualA77IdentityFresh(identity))
		require.NoError(t, openErr)
		t.Cleanup(func() { _ = unit.Close() })
	}
	marshaller, hasher := meta.pcf.coreData.InternalMarshalizer(), meta.pcf.coreData.Hasher()
	for i, token := range tokens {
		qualSP238HPlantBeforeDrivers(t, meta.user, marshaller, func(raw []byte) []byte { return hasher.Compute(string(raw)) }, identity.Domain(), []byte(token), family, []byte{byte(i + 1)})
	}
	header := &block.MetaBlockV3{Nonce: 29, Round: 459, Epoch: 12, ChainID: []byte("unit-chain"),
		PrevHash: hasher.Compute("synthetic prior metachain block")}
	raw, err := marshaller.Marshal(header)
	require.NoError(t, err)
	require.NoError(t, owners.BeginBlock(header, hasher.Compute(string(raw))))
	run := func(input *vmcommon.ContractCallInput) *vmcommon.VMOutput {
		t.Helper()
		output, runErr := meta.system.RunSmartContractCall(input)
		require.NoError(t, runErr)
		return output
	}
	apply := func(shard uint32, call *vmcommon.ContractCallInput, hash string) {
		t.Helper()
		call.CurrentTxHash = []byte(hash)
		result, callErr := shards[shard].hook.ProcessBuiltInFunction(call)
		require.NoError(t, callErr)
		require.Equal(t, vmcommon.Ok, result.ReturnCode)
	}

	ids := map[string][][]byte{}
	for ordinal, token := range tokens {
		member := binary.BigEndian.AppendUint64([]byte(token), uint64(ordinal))
		_, err = owners.DRWACarrierFunding().Accept(drwa.RegistryDeltaCarrierClass, member, 3, 4000+3*60000)
		require.NoError(t, err)
		require.NoError(t, owners.DRWARegistrationEffects().Withhold(meta.user, []byte(token), uint64(ordinal), nil))
		require.NoError(t, owners.DRWAOpenEffects().Initialize([]byte(token)))
		for shard := uint32(0); shard < 3; shard++ {
			sent := run(qualSP225ESDTCall(drwa.RegistryDeltaRedriveFunctionName, []byte(token), binary.BigEndian.AppendUint32(nil, shard)))
			require.Equal(t, vmcommon.Ok, sent.ReturnCode, sent.ReturnMessage)
			calls := qualSP222Released(t, sent, uint8(shard))
			require.Len(t, calls, 1)
			apply(shard, calls[0], "delta "+token)
			require.Equal(t, vmcommon.Ok, run(qualSP238Callback(token, uint64(ordinal), uint8(shard), 60000)).ReturnCode)
		}
	}
	registryFinal := qualSP238HCreditCopiedRegistry(t, meta, owners, shards, header,
		map[string]uint64{tokens[0]: 0, tokens[1]: 1})
	for _, token := range tokens {
		open := qualSP225ESDTCall(drwa.RegistrationReadinessFunctionName, []byte(token))
		open.CurrentTxHash, open.GasProvided = hasher.Compute("the driving transaction of "+token), 1<<30
		opened := run(open)
		require.Equal(t, vmcommon.Ok, opened.ReturnCode, opened.ReturnMessage)
		ids[token], err = owners.DRWABurnForAllReadiness().Effects([]byte(token))
		require.NoError(t, err)
		require.Len(t, ids[token], 2)
		for shard := uint32(0); shard < 3; shard++ {
			for i, leg := range qualSP222Released(t, opened, uint8(shard)) {
				apply(shard, leg, token+" leg"+string(rune('a'+i)))
			}
		}
	}
	final := qualSP238HContinueFinal(t, meta, owners, shards, registryFinal)
	evidenceOf := func(token string, effect int, shard uint32) []byte {
		key, _, appliedErr := drwaAdminEffectFunctionOf(shards[shard].builtIns).AppliedLeg(ids[token][effect])
		require.NoError(t, appliedErr)
		return final.evidence(int(shard), shards[shard].store, key)
	}
	acknowledge := func(id []byte, shard uint32, evidence []byte) *vmcommon.VMOutput {
		call := qualSP225ESDTCall(drwa.AdminEffectAcknowledgeFunctionName, id, binary.BigEndian.AppendUint32(nil, shard), evidence)
		call.CurrentTxHash, call.GasProvided = hasher.Compute("acknowledge"), 1<<30
		return run(call)
	}

	// Each token's canonical evidence under the other token's effect id.
	for i, token := range tokens {
		other := tokens[1-i]
		for effect := 0; effect < 2; effect++ {
			for shard := uint32(0); shard < 3; shard++ {
				root, rootErr := meta.user.RootHash()
				require.NoError(t, rootErr)
				qualSP238HDRWARefusal(t, acknowledge(ids[other][effect], shard, evidenceOf(token, effect, shard)),
					"%s's evidence under %s's effect %d, shard %d", token, other, effect, shard)
				after, rootErr := meta.user.RootHash()
				require.NoError(t, rootErr)
				require.Equal(t, root, after, "nothing written")
			}
		}
		require.Error(t, owners.DRWABurnForAllReadiness().Verify([]byte(token)), "%s: not ready", token)
	}
	// The right presentations establish both.
	for _, token := range tokens {
		for effect := 0; effect < 2; effect++ {
			for shard := uint32(0); shard < 3; shard++ {
				credited := acknowledge(ids[token][effect], shard, evidenceOf(token, effect, shard))
				require.Equal(t, vmcommon.Ok, credited.ReturnCode, "%s effect %d shard %d: %s", token, effect, shard, credited.ReturnMessage)
			}
		}
		require.NoError(t, owners.DRWABurnForAllReadiness().Verify([]byte(token)), "%s: ready", token)
	}
}
