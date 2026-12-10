package processing

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// SP2-21 / SP2-25 R02.04, R06.04, R07.04, third round, portable: the same
// source runs on the candidate and on upstream 5123176d1f. Four of the
// metachain endpoints whose DRWA refusal round two showed (unPause,
// unsetBurnRoleGlobally, changeSFTToMetaESDT, updateTokenID) are called by
// the contract on token records the native ESDT system contract ACCEPTS:
//   - unPause needs a paused token (esdt.go togglePause);
//   - unsetBurnRoleGlobally needs the global burn role
//     (esdt.go unsetBurnRoleGlobally, checkIfDefinedRoleExistsInToken);
//   - changeSFTToMetaESDT needs a semi-fungible token (esdt.go changeSFTToMetaESDT);
//   - updateTokenID needs a NonFungibleESDT (esdt.go updateTokenID).
// This file pins the native acceptance of exactly those calls on exactly
// those records; on a DRWA node the same records belong to regulated tokens
// (qual_claude_sp221_225_wasm_refusal_r3_test.go).

const (
	// qualCWPausedToken is a fungible token that is paused and carries the
	// global burn role.
	qualCWPausedToken = "RPAU-abcdef"
	// qualCWSFTToken is a semi-fungible token.
	qualCWSFTToken = "RSFT-abcdef"
	// qualCWNFTToken is a non-fungible token of the type before updateTokenID.
	qualCWNFTToken = "RNFT-abcdef"
)

var qualCWAcceptTokens = []string{qualCWPausedToken, qualCWSFTToken, qualCWNFTToken}

// qualCWAcceptObservedTokens are the ESDT system contract records each step
// of these scenarios observes.
var qualCWAcceptObservedTokens = append(append([]string(nil), qualCWMetaTokens...), qualCWAcceptTokens...)

// qualCWSeedAcceptTokens writes the ESDT system contract's records of the
// three tokens, owned by the contract (synthetic pre-state, as an earlier
// issue, pause and setBurnRoleGlobally by the contract would leave it).
func qualCWSeedAcceptTokens(t *testing.T, store *state.AccountsDB, owner []byte) {
	t.Helper()
	account, err := store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	contract := account.(state.UserAccountHandler)
	for _, token := range []struct {
		id, kind string
		paused   bool
		burnAll  bool
	}{
		{qualCWPausedToken, core.FungibleESDT, true, true}, {qualCWSFTToken, core.SemiFungibleESDT, false, false},
		{qualCWNFTToken, core.NonFungibleESDT, false, false},
	} {
		data := &systemSmartContracts.ESDTDataV2{OwnerAddress: bytes.Clone(owner),
			TokenName: []byte("Token" + token.id[:4]), TickerName: []byte(token.id[:len(token.id)-7]), TokenType: []byte(token.kind),
			Mintable: true, Burnable: true, CanPause: true, CanFreeze: true, CanWipe: true, Upgradable: true, CanChangeOwner: true,
			CanAddSpecialRoles: true, CanTransferNFTCreateRole: true, MintedValue: big.NewInt(0), BurntValue: big.NewInt(0), IsPaused: token.paused}
		if token.burnAll {
			data.SpecialRoles = []*systemSmartContracts.ESDTRoles{{Address: []byte{}, Roles: [][]byte{[]byte(vmcommon.ESDTRoleBurnForAll)}}}
		}
		record, marshalErr := (&marshal.GogoProtoMarshalizer{}).Marshal(data)
		require.NoError(t, marshalErr)
		require.NoError(t, contract.SaveKeyValue([]byte(token.id), record))
	}
	require.NoError(t, store.SaveAccount(contract))
	_, err = store.Commit()
	require.NoError(t, err)
}

// qualCWAcceptScenarios are the four calls, each naming the token whose
// record the native contract accepts (Ordinary is that token).
func qualCWAcceptScenarios() []qualCWMetaScenario {
	tokenOnly := func(_ *qualCWShard, token string) [][]byte { return [][]byte{[]byte(token)} }
	return []qualCWMetaScenario{
		{Name: "A_unPause", Families: []string{"R02"}, Function: "unPause", Arguments: tokenOnly, Ordinary: qualCWPausedToken, Regulated: true},
		{Name: "A_unsetBurnRoleGlobally", Families: []string{"R02"}, Function: "unsetBurnRoleGlobally", Arguments: tokenOnly,
			Ordinary: qualCWPausedToken, Regulated: true},
		{Name: "A_changeSFTToMetaESDT", Families: []string{"R06"}, Function: "changeSFTToMetaESDT", Ordinary: qualCWSFTToken, Regulated: true,
			Arguments: func(_ *qualCWShard, token string) [][]byte { return [][]byte{[]byte(token), {4}} }},
		{Name: "A_updateTokenID", Families: []string{"R07"}, Function: "updateTokenID", Arguments: tokenOnly, Ordinary: qualCWNFTToken, Regulated: true},
	}
}

// qualCWAcceptMetaNode is a metachain node over the ESDT system contract
// records of round two and of this round.
func qualCWAcceptMetaNode(t *testing.T, owner []byte, hk qualCWMetaHooks) *qualCWMeta {
	t.Helper()
	store := integrationtests.CreateInMemoryShardAccountsDB()
	qualCWSeedMetaTokens(t, store, owner)
	qualCWSeedAcceptTokens(t, store, owner)
	return qualCWMetaNode(t, store, hk)
}

func qualCWDecodeRecord(t *testing.T, value string) *systemSmartContracts.ESDTDataV2 {
	t.Helper()
	raw, err := hex.DecodeString(value)
	require.NoError(t, err)
	require.NotEmpty(t, raw)
	record := &systemSmartContracts.ESDTDataV2{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(record, raw))
	return record
}

func qualCWHasBurnForAll(record *systemSmartContracts.ESDTDataV2) bool {
	for _, role := range record.SpecialRoles {
		for _, name := range role.Roles {
			if bytes.Equal(name, []byte(vmcommon.ESDTRoleBurnForAll)) {
				return true
			}
		}
	}
	return false
}

// qualCWRequireAccepted pins what the native contract does with the call:
// it executes on the metachain, changes the named record exactly as the
// endpoint does, and the contract's callback and any global setting for the
// shard are applied there.
func qualCWRequireAccepted(t *testing.T, scenario qualCWMetaScenario, before map[string]string, hop qualCWMetaHop) {
	t.Helper()
	require.Empty(t, hop.Meta.Err, scenario.Name)
	require.Equal(t, vmcommon.Ok.String(), hop.Meta.Code, "%s: the native ESDT system contract accepts the call", scenario.Name)
	old, updated := qualCWDecodeRecord(t, before[scenario.Ordinary]), qualCWDecodeRecord(t, hop.Meta.Records[scenario.Ordinary])
	switch scenario.Function {
	case "unPause":
		require.True(t, old.IsPaused)
		require.False(t, updated.IsPaused, "the token is un-paused")
	case "unsetBurnRoleGlobally":
		require.True(t, qualCWHasBurnForAll(old))
		require.False(t, qualCWHasBurnForAll(updated), "the global burn role is removed")
	case "changeSFTToMetaESDT":
		require.Equal(t, []byte(core.SemiFungibleESDT), old.TokenType)
		require.Equal(t, []byte(core.MetaESDT), updated.TokenType, "the type is changed")
		require.Equal(t, uint32(4), updated.NumDecimals)
	case "updateTokenID":
		require.Equal(t, []byte(core.NonFungibleESDT), old.TokenType)
		require.Equal(t, []byte(core.NonFungibleESDTv2), updated.TokenType, "the type is updated")
	default:
		require.Failf(t, "unexpected scenario", scenario.Name)
	}
	for token, value := range before {
		if token != scenario.Ordinary {
			require.Equal(t, value, hop.Meta.Records[token], "%s: only the named record changes", token)
		}
	}
	require.NotEmpty(t, hop.Incoming, "%s: the metachain answers the contract", scenario.Name)
	for _, step := range hop.Return {
		require.Empty(t, step.Err, step.Name)
		require.Equal(t, vmcommon.Ok.String(), step.Code, "%s: the shard applies the metachain's answer", step.Name)
	}
}

// qualCWMetaAcceptTranscript runs the four calls, in order, through one shard
// and one metachain node without DRWA, checking each.
func qualCWMetaAcceptTranscript(t *testing.T, shard *qualCWShard, meta *qualCWMeta) []qualCWMetaHop {
	t.Helper()
	var hops []qualCWMetaHop
	for _, scenario := range qualCWAcceptScenarios() {
		before := meta.observedRecords(t, qualCWAcceptObservedTokens)
		hop := qualCWRunMetaHop(t, shard, meta, scenario, scenario.Ordinary, qualCWAcceptObservedTokens)
		t.Logf("META_ACCEPT %s meta=%s err=%q results=%d incoming=%d", scenario.Name, hop.Meta.Code, hop.Meta.Err, len(hop.Meta.Results), len(hop.Incoming))
		qualCWRequireAccepted(t, scenario, before, hop)
		hops = append(hops, hop)
	}
	return hops
}

// observedRecords are the ESDT system contract's records of the tokens, as
// processResult reports them.
func (n *qualCWMeta) observedRecords(t *testing.T, tokens []string) map[string]string {
	t.Helper()
	account, err := n.store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	contract := account.(state.UserAccountHandler)
	out := map[string]string{}
	for _, token := range tokens {
		raw, _, retrieveErr := contract.RetrieveValue([]byte(token))
		require.NoError(t, retrieveErr)
		out[token] = hex.EncodeToString(raw)
	}
	return out
}

// TestQualClaudeSP221225WasmMetaAcceptPortable: on the shard and metachain
// nodes without DRWA, the contract's asynchronous unPause,
// unsetBurnRoleGlobally, changeSFTToMetaESDT and updateTokenID calls are
// accepted and executed. The transcript is logged for the byte comparison of
// the candidate run with the upstream run.
func TestQualClaudeSP221225WasmMetaAcceptPortable(t *testing.T) {
	shard := qualCWNode(t, qualCWHooks{})
	meta := qualCWAcceptMetaNode(t, shard.c1, qualCWMetaHooks{})
	hops := qualCWMetaAcceptTranscript(t, shard, meta)
	require.Len(t, hops, len(qualCWAcceptScenarios()))
	t.Logf("QUAL_CW_META_ACCEPT_TRANSCRIPT=%s", qualCWJSON(t, qualCWMetaTranscriptView(hops, false)))
}
