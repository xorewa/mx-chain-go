package processing

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// SP2-21 / SP2-25 R02.04, R06.04, R07.04, third round, on the candidate only.
// Round two refused unPause, unsetBurnRoleGlobally, changeSFTToMetaESDT and
// updateTokenID on a regulated FUNGIBLE, un-paused token without the global
// burn role, which the native ESDT system contract would refuse as well.
// Here the regulated tokens carry the records the native contract accepts
// (qual_claude_sp221_225_wasm_meta_accept_test.go): a paused fungible token
// with the global burn role, a semi-fungible token and a NonFungibleESDT.
// They are members of the DRWA registry on the shard (production
// registration and registry delta) and on the metachain (the DRWA genesis
// registry the metachain's classification owner reads). For each call, the
// same record on the node pair without DRWA is accepted and executed; on the
// enforced pair the ESDT system contract refuses it at its entry and the
// metachain and the shard are left as a twin that never received it.

// qualCWRegisteredTokens are the registry members of this round, with the
// token type the creator fans out.
var qualCWRegisteredTokens = []struct{ id, kind string }{
	{qualCWRegulated, core.FungibleESDT}, {qualCWPausedToken, core.FungibleESDT}, {qualCWSFTToken, core.SemiFungibleESDT},
	{qualCWNFTToken, core.NonFungibleESDT},
}

// qualCWMultiRegistration is the registration of qualSP222Registration for
// every member of qualCWRegisteredTokens in one metachain block: the outputs
// it releases, one per member, in registration order.
func qualCWMultiRegistration(t *testing.T) []*vmcommon.VMOutput {
	t.Helper()
	store := integrationtests.CreateInMemoryShardAccountsDB()
	account, err := store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte(core.ProtectedKeyPrefix+"DRWA@registry@count"), make([]byte, 8)))
	require.NoError(t, store.SaveAccount(account))
	_, err = store.Commit()
	require.NoError(t, err)
	registration, boundary, err := drwa.NewRegistryRegistration(store,
		&testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: core.MetachainShardId}, uint64(len(qualCWRegisteredTokens)))
	require.NoError(t, err)
	effects := &qualSP222Effects{}
	require.NoError(t, registration.SetRegistrationEffects(effects))
	for _, token := range qualCWRegisteredTokens {
		token := token
		require.NoError(t, registration.RegisterToken(func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, OutputAccounts: map[string]*vmcommon.OutputAccount{}}
			index := uint32(0)
			for _, function := range []string{vmcommon.BuiltInFunctionESDTSetBurnRoleForAll, core.ESDTSetTokenType} {
				for shard := uint8(0); shard < 3; shard++ {
					address := bytes.Clone(core.SystemAccountAddress)
					address[len(address)-1] = shard
					if output.OutputAccounts[string(address)] == nil {
						output.OutputAccounts[string(address)] = &vmcommon.OutputAccount{Address: address}
					}
					data := function + "@" + hex.EncodeToString([]byte(token.id))
					if function == core.ESDTSetTokenType {
						data += "@" + hex.EncodeToString([]byte(token.kind))
					}
					output.OutputAccounts[string(address)].OutputTransfers = append(output.OutputAccounts[string(address)].OutputTransfers,
						vmcommon.OutputTransfer{Index: index, Value: big.NewInt(0), Data: []byte(data)})
					index++
				}
			}
			return []byte(token.id), output, nil
		}))
	}
	_, outputs, err := boundary.Commit()
	require.NoError(t, err)
	require.Len(t, outputs, len(qualCWRegisteredTokens))
	require.Len(t, effects.held, 6*len(qualCWRegisteredTokens), "the creator's fan-out is held until every shard has acknowledged")
	return outputs
}

// qualCWMultiRegister applies the released registry deltas on an enforced
// shard node, one block each, and checks the production classifier.
func qualCWMultiRegister(t *testing.T, n *qualCWShard) *qualCWShard {
	t.Helper()
	for _, output := range qualCWMultiRegistration(t) {
		released := qualSP222Released(t, output, 0)
		require.Len(t, released, 1)
		require.Equal(t, drwa.RegistryDeltaFunctionName, released[0].Function)
		n.hk.begin(t)
		_, err := n.hook.ProcessBuiltInFunction(released[0])
		require.NoError(t, err)
		n.commit()
	}
	classifier := n.pcf.drwaShardTokenClassifier()
	require.NotNil(t, classifier)
	for _, token := range qualCWRegisteredTokens {
		regulated, err := classifier.ClassifyToken([]byte(token.id))
		require.NoError(t, err)
		require.True(t, regulated, "%s is a registry member on the shard", token.id)
	}
	for _, token := range []string{qualCWOrdinaryA, qualCWOrdinaryB, qualCWOrdinarySFT, qualCWOrdinaryNFT} {
		regulated, err := classifier.ClassifyToken([]byte(token))
		require.NoError(t, err)
		require.False(t, regulated, token)
	}
	n.hk.begin(t)
	return n
}

// qualCWMultiDRWAMetaNode is the enforced metachain node of round two over a
// DRWA genesis whose registry holds every member of qualCWRegisteredTokens,
// with the ESDT system contract records of both rounds.
func qualCWMultiDRWAMetaNode(t *testing.T, owner []byte) (*qualCWMeta, *qualCWDRWAMeta) {
	t.Helper()
	store := integrationtests.CreateInMemoryShardAccountsDB()
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	members := make([]string, 0, len(qualCWRegisteredTokens))
	for _, token := range qualCWRegisteredTokens {
		members = append(members, token.id)
	}
	qualSP225PopulateGenesisStore(t, store, records, retainedBytes, newRecordsPerEpoch, members...)
	qualCWSeedMetaTokens(t, store, owner)
	qualCWSeedAcceptTokens(t, store, owner)
	hk, d := qualCWDRWAMetaHooks()
	meta := qualCWMetaNode(t, store, hk)
	hk.begin(t)
	for _, token := range members {
		regulated, err := d.owner.ClassifyToken([]byte(token))
		require.NoError(t, err)
		require.True(t, regulated, "%s is a registry member on the metachain", token)
	}
	for _, token := range []string{qualCWOrdinaryA, qualCWOrdinarySFT, qualCWOrdinaryNFT} {
		regulated, err := d.owner.ClassifyToken([]byte(token))
		require.NoError(t, err)
		require.False(t, regulated, token)
	}
	return meta, d
}

// TestQualClaudeSP221225WasmMetaRegulatedRefusalOfAcceptedCalls: for each of
// the four calls, the node pair without DRWA accepts it on the token's record
// (qualCWRequireAccepted), and the enforced pair, holding the identical
// record for a regulated token, refuses it at the ESDT system contract's
// entry: no record changes, the metachain's state is unchanged and its
// committed root equals a twin's that never received the call, the only
// result is the contract's callback carrying the refusal, nothing is sent to
// a system account, and the shard's positions, system account and contract
// token state are unchanged.
func TestQualClaudeSP221225WasmMetaRegulatedRefusalOfAcceptedCalls(t *testing.T) {
	for _, scenario := range qualCWAcceptScenarios() {
		scenario := scenario
		token := scenario.Ordinary
		t.Run(strings.Join(scenario.Families, "_")+"/"+scenario.Name, func(t *testing.T) {
			// The native pair accepts the call on this record.
			nativeShard := qualCWNode(t, qualCWHooks{})
			nativeMeta := qualCWAcceptMetaNode(t, nativeShard.c1, qualCWMetaHooks{})
			nativeBefore := nativeMeta.observedRecords(t, qualCWAcceptObservedTokens)
			accepted := qualCWRunMetaHop(t, nativeShard, nativeMeta, scenario, token, qualCWAcceptObservedTokens)
			t.Logf("NATIVE_ACCEPT %s code=%s err=%q results=%d", scenario.Name, accepted.Meta.Code, accepted.Meta.Err, len(accepted.Meta.Results))
			qualCWRequireAccepted(t, scenario, nativeBefore, accepted)

			// The enforced pair holds the identical record for a regulated token.
			hk, _ := qualCWDRWAHooks()
			shard := qualCWMultiRegister(t, qualCWNode(t, hk))
			require.Equal(t, nativeShard.c1, shard.c1)
			meta, d := qualCWMultiDRWAMetaNode(t, shard.c1)
			twin, _ := qualCWMultiDRWAMetaNode(t, shard.c1)
			metaStart, err := meta.store.RootHash()
			require.NoError(t, err)
			twinStart, err := twin.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, metaStart, twinStart)
			recordsBefore := meta.records(t, qualCWAcceptObservedTokens)
			require.Equal(t, nativeBefore[token], recordsBefore[token], "the record the native contract accepted")
			shardBefore := shard.balances()
			systemBefore := qualCWLogicalData(t, shard, qualCWSystemAccount())
			contractTokensBefore := qualCWTokenKeys(qualCWLogicalData(t, shard, shard.c1))

			hop := qualCWRunMetaHop(t, shard, meta, scenario, token, qualCWAcceptObservedTokens)
			t.Logf("META_REFUSAL %s code=%s err=%q results=%d record_changed=%v", scenario.Name, hop.Meta.Code, hop.Meta.Err,
				len(hop.Meta.Results), hop.Meta.Records[token] != recordsBefore[token])
			require.Empty(t, hop.Meta.Err)
			require.Equal(t, vmcommon.UserError.String(), hop.Meta.Code, "the call the native contract accepts is refused")
			require.Equal(t, recordsBefore, hop.Meta.Records, "no token record changed")
			require.Equal(t, metaStart, mustDecodeHex(t, hop.Meta.Root), "the refused call left the metachain's state unchanged")
			committed, err := meta.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, twinStart, committed, "equal to the twin that never received the call")
			require.Len(t, meta.results, 1, "only the asynchronous callback is emitted")
			callback, isSCR := meta.results[0].(*smartContractResult.SmartContractResult)
			require.True(t, isSCR)
			require.Equal(t, shard.c1, callback.RcvAddr)
			require.Contains(t, string(callback.ReturnMessage), qualCWMetaRefusal)
			require.False(t, bytes.HasPrefix(callback.RcvAddr, core.SystemAccountAddress[:len(core.SystemAccountAddress)-1]), "no fan-out to a system account")
			regulated, err := d.owner.ClassifyToken([]byte(token))
			require.NoError(t, err)
			require.True(t, regulated)

			require.Len(t, hop.Return, 1)
			require.Equal(t, vmcommon.Ok.String(), hop.Return[0].Code, hop.Return[0].Err)
			code, message := shard.lastCallback(t)
			require.NotEqual(t, []byte{0}, code, "the contract's callback reports the failed call")
			require.Contains(t, string(message), qualCWMetaRefusal, "the refusal reaches the contract, the actual caller")
			require.Equal(t, shardBefore, shard.balances(), "no position moved")
			require.Equal(t, systemBefore, qualCWLogicalData(t, shard, qualCWSystemAccount()), "no global setting or token type reached the shard")
			require.Equal(t, contractTokensBefore, qualCWTokenKeys(qualCWLogicalData(t, shard, shard.c1)), "the contract's token state is unchanged")
		})
	}
}
