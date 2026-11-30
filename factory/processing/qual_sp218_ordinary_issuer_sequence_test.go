package processing

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Bounded in-process issuer isolation: the same ordinary native issue operation
// succeeds before and after a product registration in the factory-built world.
// The world's existing synthetic configuration/admission fixtures are explicit;
// this is not the later installed, activated or OPEN real-node qualification.
func TestQualSP218OrdinaryIssuerIsolationAroundRegistration(t *testing.T) {
	qualSP218OrdinaryIssuerIsolation(t, core.FungibleESDT, true, false)
}

func TestQualSP218OrdinaryIssuerIsolationWithoutRegistration(t *testing.T) {
	qualSP218OrdinaryIssuerIsolation(t, core.FungibleESDT, false, false)
}

func TestQualSP218OrdinaryIssuerIsolationOtherRegistrationFamilies(t *testing.T) {
	for _, family := range []string{core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT, core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT} {
		t.Run(family, func(t *testing.T) { qualSP218OrdinaryIssuerIsolation(t, family, true, false) })
	}
}

// The normal ordinary owner performs a native property change on each
// independently issued ordinary token. The two property changes bracket B.
func TestQualSP218OrdinaryIssuerControlAroundRegistration(t *testing.T) {
	qualSP218OrdinaryIssuerIsolation(t, core.FungibleESDT, true, true)
}

func TestQualSP218OrdinaryIssuerControlWithoutRegistration(t *testing.T) {
	qualSP218OrdinaryIssuerIsolation(t, core.FungibleESDT, false, true)
}

// The issuer assigns its own ordinary-token local role on A and C.
func TestQualSP218OrdinaryIssuerRoleAroundRegistration(t *testing.T) {
	qualSP218OrdinaryIssuerIsolation(t, core.FungibleESDT, true, false, true)
}

func TestQualSP218OrdinaryIssuerRoleWithoutRegistration(t *testing.T) {
	qualSP218OrdinaryIssuerIsolation(t, core.FungibleESDT, false, false, true)
}

func TestQualSP218OrdinaryIssuerAdditionalTokenFamilies(t *testing.T) {
	for _, ordinaryType := range []string{core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT, core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT} {
		t.Run(ordinaryType, func(t *testing.T) {
			t.Run("aroundRegistration", func(t *testing.T) {
				qualSP218OrdinaryIssuerIsolationWithFamily(t, core.FungibleESDT, true, false, false, ordinaryType)
			})
			t.Run("withoutRegistration", func(t *testing.T) {
				qualSP218OrdinaryIssuerIsolationWithFamily(t, core.FungibleESDT, false, false, false, ordinaryType)
			})
		})
	}
}

// The ordinary owner's positive pause/unpause lifecycle follows the native
// property change. Each transition reads the actual native token bytes back.
func TestQualSP218OrdinaryIssuerPauseAroundRegistration(t *testing.T) {
	qualSP218OrdinaryIssuerIsolationWithFamily(t, core.FungibleESDT, true, true, false, core.FungibleESDT, true)
}

func TestQualSP218OrdinaryIssuerPauseWithoutRegistration(t *testing.T) {
	qualSP218OrdinaryIssuerIsolationWithFamily(t, core.FungibleESDT, false, true, false, core.FungibleESDT, true)
}

func qualSP218OrdinaryIssuerIsolation(t *testing.T, family string, register, changeProperties bool, roleMode ...bool) {
	t.Helper()
	qualSP218OrdinaryIssuerIsolationWithFamily(t, family, register, changeProperties, len(roleMode) == 1 && roleMode[0], core.FungibleESDT)
}

func qualSP218OrdinaryIssuerIsolationWithFamily(t *testing.T, family string, register, changeProperties, assignRole bool, ordinaryType string, pauseMode ...bool) {
	pauseLifecycle := len(pauseMode) == 1 && pauseMode[0]
	t.Helper()
	r := qualSP238RegisteringNew(t, family)
	require.Len(t, r.planted, 6)
	require.Equal(t, drwaBuilders.U64(0), r.value("DRWA@registry@count"))
	name := hex.EncodeToString([]byte("OrdinaryTest"))
	ticker := hex.EncodeToString([]byte("ORD"))
	var issue string
	var ordinaryMinted int64
	var ordinaryDecimals uint32
	switch ordinaryType {
	case core.FungibleESDT:
		issue = strings.Join([]string{"issue", name, ticker, "64", "0a"}, "@")
		ordinaryMinted, ordinaryDecimals = 100, 10
	case core.NonFungibleESDTv2:
		issue = strings.Join([]string{"issueNonFungible", name, ticker}, "@")
	case core.SemiFungibleESDT:
		issue = strings.Join([]string{"issueSemiFungible", name, ticker}, "@")
	case core.MetaESDT:
		issue = strings.Join([]string{"registerMetaESDT", name, ticker, "0a"}, "@")
		ordinaryDecimals = 10
	case core.DynamicNFTESDT:
		issue = strings.Join([]string{"registerDynamic", name, ticker, hex.EncodeToString([]byte("NFT"))}, "@")
	case core.DynamicSFTESDT:
		issue = strings.Join([]string{"registerDynamic", name, ticker, hex.EncodeToString([]byte("SFT"))}, "@")
	case core.DynamicMetaESDT:
		issue = strings.Join([]string{"registerDynamic", name, ticker, hex.EncodeToString([]byte("META")), "0a"}, "@")
		ordinaryDecimals = 10
	default:
		t.Fatal("unrecognized ordinary test family")
	}
	type resultProjection struct {
		InputGasLimit uint64
		InputGasPrice uint64
		Results       []smartContractResult.SmartContractResult
	}
	sendOrdinary := func(value int64, call string) ([]string, resultProjection) {
		t.Helper()
		w := r.w
		tx, txHash, receipt := w.originalWithValue(r.key, r.issuer, r.nonce, big.NewInt(value), call)
		r.nonce++
		encoded, err := w.source.ProtoMarshalizer.Marshal(tx)
		require.NoError(t, err)
		w.pool.AddDataWithNativeValidationReceipt(txHash, tx, len(encoded), process.ShardCacherIdentifier(r.shard, core.MetachainShardId), receipt)
		last, err := w.process(&block.MiniBlock{SenderShardID: r.shard, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: [][]byte{txHash}})
		projection := resultProjection{InputGasLimit: tx.GasLimit, InputGasPrice: tx.GasPrice}
		for _, result := range w.results {
			scr, ok := result.(*smartContractResult.SmartContractResult)
			require.True(t, ok)
			encoded, err := json.Marshal(scr)
			require.NoError(t, err)
			var snapshot smartContractResult.SmartContractResult
			require.NoError(t, json.Unmarshal(encoded, &snapshot))
			// The emitted SCR belongs to this exact ordinary transaction.
			require.Equal(t, txHash, snapshot.OriginalTxHash)
			snapshot.OriginalTxHash = nil
			if string(snapshot.PrevTxHash) == string(txHash) {
				snapshot.PrevTxHash = nil
			}
			// Native system-SC results use their own output nonce, not the
			// issuing account nonce. Preserve it in the A/C comparison.
			projection.Results = append(projection.Results, snapshot)
		}
		// The factory-built metachain forwards the native intermediate SCRs.
		// Assert the observed native contract, not an empty-container artefact.
		seen := w.outcome()
		require.NoError(t, err)
		require.Equal(t, 0, last)
		completed := 0
		for i, out := range seen {
			if strings.HasPrefix(out, "completedTxEvent|") {
				require.Equal(t, "completedTxEvent|"+string(txHash), out, "completion must identify this exact ordinary transaction")
				seen[i] = "completedTxEvent|ORD-TX-HASH"
				completed++
			}
			require.False(t, strings.HasPrefix(out, "signalError|"), "ordinary native issue must succeed: %q", out)
		}
		method := strings.SplitN(call, "@", 2)[0]
		var expected []string
		wantCompleted := 0
		switch method {
		case "issue", "issueNonFungible", "issueSemiFungible", "registerMetaESDT", "registerDynamic":
			expected = []string{"ESDTSetBurnRoleForAll", "ESDTSetBurnRoleForAll", "ESDTSetBurnRoleForAll",
				"ESDTSetTokenType", "ESDTSetTokenType", "ESDTSetTokenType"}
			if method == "issue" {
				expected = append(expected, "ESDTTransfer")
			}
		case "controlChanges":
			wantCompleted = 1
		case "setSpecialRole":
			expected = []string{"ESDTSetRole"}
		case "pause":
			expected = []string{"ESDTPause", "ESDTPause", "ESDTPause"}
		case "unPause":
			expected = []string{"ESDTUnPause", "ESDTUnPause", "ESDTUnPause"}
		default:
			t.Fatalf("unexpected ordinary operation %q", method)
		}
		require.Equal(t, wantCompleted, completed)
		require.Len(t, projection.Results, len(expected))
		for i, name := range expected {
			result := projection.Results[i]
			require.Equal(t, name, strings.SplitN(string(result.Data), "@", 2)[0])
			wantNonce := uint64(0)
			if name == "ESDTSetTokenType" {
				wantNonce = 1
			}
			require.Equal(t, wantNonce, result.Nonce)
		}
		return seen, projection
	}
	type propertyProjection struct {
		Events          []string
		Execution       resultProjection
		PauseEvents     [][]string
		PauseExecutions []resultProjection
	}
	ordinary := func() (string, []byte, []string, resultProjection, propertyProjection) {
		t.Helper()
		seen, projection := sendOrdinary(1000, issue)
		id := ""
		for _, out := range seen {
			if strings.HasPrefix(out, "upgradeProperties|") {
				id = strings.Split(out, "|")[1]
			}
		}
		require.Regexp(t, "^ORD-[0-9a-f]{6}$", id)
		if ordinaryType == core.FungibleESDT {
			transfer := projection.Results[6]
			require.Equal(t, r.issuer, transfer.RcvAddr)
			require.Equal(t, "ESDTTransfer@"+hex.EncodeToString([]byte(id))+"@64", string(transfer.Data))
		}
		account, err := r.w.node.user.GetExistingAccount(core.ESDTSCAddress)
		require.NoError(t, err)
		data, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(id))
		require.NoError(t, err)
		require.NotEmpty(t, data)
		token := &systemSmartContracts.ESDTDataV2{}
		require.NoError(t, r.w.source.ProtoMarshalizer.Unmarshal(token, data))
		require.Equal(t, r.issuer, token.OwnerAddress)
		require.Equal(t, []byte(ordinaryType), token.TokenType)
		require.Equal(t, []byte("OrdinaryTest"), token.TokenName)
		require.Equal(t, []byte("ORD"), token.TickerName)
		require.Zero(t, big.NewInt(ordinaryMinted).Cmp(token.MintedValue))
		require.Equal(t, ordinaryDecimals, token.NumDecimals)
		require.Empty(t, r.value("DRWA@registry@member@"+id))
		control := propertyProjection{}
		if changeProperties {
			require.True(t, token.Upgradable)
			require.False(t, token.CanPause)
			call := strings.Join([]string{"controlChanges", hex.EncodeToString([]byte(id)), hex.EncodeToString([]byte("canPause")), hex.EncodeToString([]byte("true"))}, "@")
			control.Events, control.Execution = sendOrdinary(0, call)
			account, err = r.w.node.user.GetExistingAccount(core.ESDTSCAddress)
			require.NoError(t, err)
			data, _, err = account.(state.UserAccountHandler).RetrieveValue([]byte(id))
			require.NoError(t, err)
			var changed systemSmartContracts.ESDTDataV2
			require.NoError(t, r.w.source.ProtoMarshalizer.Unmarshal(&changed, data))
			token.CanPause = true
			require.Equal(t, *token, changed, "normal property change changes only the chosen native property")
			require.Empty(t, r.value("DRWA@registry@member@"+id))
		}
		if pauseLifecycle {
			require.True(t, changeProperties)
			require.True(t, token.CanPause)
			for step, call := range []string{"pause", "unPause"} {
				events, execution := sendOrdinary(0, call+"@"+hex.EncodeToString([]byte(id)))
				logID := []string{core.BuiltInFunctionESDTPause, core.BuiltInFunctionESDTUnPause}[step]
				require.Contains(t, events, logID+"|"+id, "native log must identify the ordinary token and exact transition")
				control.PauseEvents = append(control.PauseEvents, events)
				control.PauseExecutions = append(control.PauseExecutions, execution)
				account, err = r.w.node.user.GetExistingAccount(core.ESDTSCAddress)
				require.NoError(t, err)
				data, _, err = account.(state.UserAccountHandler).RetrieveValue([]byte(id))
				require.NoError(t, err)
				var actual systemSmartContracts.ESDTDataV2
				require.NoError(t, r.w.source.ProtoMarshalizer.Unmarshal(&actual, data))
				token.IsPaused = step == 0
				require.Equal(t, *token, actual, "native pause lifecycle changes only the ordinary token pause flag")
				require.Empty(t, r.value("DRWA@registry@member@"+id))
			}
			require.False(t, token.IsPaused)
		}
		if assignRole {
			require.True(t, token.CanAddSpecialRoles)
			require.Len(t, token.SpecialRoles, 1)
			require.Empty(t, token.SpecialRoles[0].Address)
			require.Equal(t, [][]byte{[]byte(vmcommon.ESDTRoleBurnForAll)}, token.SpecialRoles[0].Roles)
			call := strings.Join([]string{"setSpecialRole", hex.EncodeToString([]byte(id)), hex.EncodeToString(r.issuer), hex.EncodeToString([]byte(core.ESDTRoleLocalMint))}, "@")
			control.Events, control.Execution = sendOrdinary(0, call)
			account, err = r.w.node.user.GetExistingAccount(core.ESDTSCAddress)
			require.NoError(t, err)
			data, _, err = account.(state.UserAccountHandler).RetrieveValue([]byte(id))
			require.NoError(t, err)
			var changed systemSmartContracts.ESDTDataV2
			require.NoError(t, r.w.source.ProtoMarshalizer.Unmarshal(&changed, data))
			token.SpecialRoles = append(token.SpecialRoles, &systemSmartContracts.ESDTRoles{Address: r.issuer, Roles: [][]byte{[]byte(core.ESDTRoleLocalMint)}})
			require.Equal(t, *token, changed, "native role assignment changes only the ordinary token's role list")
			require.Empty(t, r.value("DRWA@registry@member@"+id))
		}
		return id, data, seen, projection, control
	}
	query := func(id string) *vmcommon.VMOutput {
		t.Helper()
		input := qualSP225ESDTCall("getTokenProperties", []byte(id))
		input.CallerAddr = r.issuer
		out, err := r.w.node.system.RunSmartContractCall(input)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, out.ReturnCode)
		require.Len(t, out.ReturnData, 18)
		require.Equal(t, []byte("OrdinaryTest"), out.ReturnData[0])
		require.Equal(t, []byte(ordinaryType), out.ReturnData[1])
		require.Equal(t, r.issuer, out.ReturnData[2])
		require.Equal(t, []byte(big.NewInt(ordinaryMinted).String()), out.ReturnData[3])
		require.Equal(t, []byte(fmt.Sprintf("NumDecimals-%d", ordinaryDecimals)), out.ReturnData[5])
		if changeProperties {
			require.Equal(t, []byte("CanPause-true"), out.ReturnData[11])
		}
		return out
	}
	a, aData, aOut, aProjection, aControl := ordinary()
	aBefore := query(a)
	require.Equal(t, drwaBuilders.U64(0), r.value("DRWA@registry@count"))
	b := ""
	if register {
		last, err, seen := r.send(0, r.intentCall())
		require.NoError(t, err)
		require.Equal(t, 0, last)
		for _, out := range seen {
			require.False(t, strings.HasPrefix(out, "signalError|"), "expected successful native registration phase: %q", out)
		}
		last, err, seen = r.send(1000, r.registrationCall())
		require.NoError(t, err)
		require.Equal(t, 0, last)
		for _, out := range seen {
			require.False(t, strings.HasPrefix(out, "signalError|"), "expected successful native registration phase: %q", out)
			if strings.HasPrefix(out, "upgradeProperties|") {
				b = strings.Split(out, "|")[1]
			}
		}
		require.Regexp(t, "^TOKEN-[0-9a-f]{6}$", b)
		require.Equal(t, drwaBuilders.U64(1), r.value("DRWA@registry@count"))
		require.Equal(t, []byte{1}, r.value("DRWA@registry@member@"+b))
	}
	c, cData, cOut, cProjection, cControl := ordinary()
	aAfter := query(a)
	cAfter := query(c)
	require.NotEqual(t, a, c)
	if register {
		require.Equal(t, drwaBuilders.U64(1), r.value("DRWA@registry@count"))
		require.Equal(t, []byte{1}, r.value("DRWA@registry@member@"+b))
	} else {
		require.Equal(t, drwaBuilders.U64(0), r.value("DRWA@registry@count"))
	}
	require.Empty(t, r.value("DRWA@registry@member@"+a))
	require.Equal(t, aData, cData, "same issuer and ordinary arguments produce identical native token record bytes")
	normalize := func(lines []string, id string) []string {
		out := make([]string, len(lines))
		for i, line := range lines {
			line = strings.ReplaceAll(line, id, "ORD-ID")
			line = strings.ReplaceAll(line, hex.EncodeToString([]byte(id)), "ORD-HEX-ID")
			out[i] = line
		}
		return out
	}
	require.Equal(t, normalize(aOut, a), normalize(cOut, c), "ordinary observable result/log projection unchanged across registration, modulo validated transaction identity and generated identifier")
	normalizeProjection := func(projection resultProjection, id string) resultProjection {
		for i := range projection.Results {
			projection.Results[i].Data = []byte(strings.ReplaceAll(strings.ReplaceAll(string(projection.Results[i].Data), id, "ORD-ID"), hex.EncodeToString([]byte(id)), "ORD-HEX-ID"))
		}
		return projection
	}
	require.Equal(t, normalizeProjection(aProjection, a), normalizeProjection(cProjection, c), "ordinary input gas and captured SCR projection unchanged")
	if changeProperties || assignRole {
		require.Equal(t, normalize(aControl.Events, a), normalize(cControl.Events, c), "ordinary owner property-change event projection unchanged across registration")
		require.Equal(t, normalizeProjection(aControl.Execution, a), normalizeProjection(cControl.Execution, c), "ordinary owner property-change gas and captured SCR projection unchanged")
	}
	if pauseLifecycle {
		require.Len(t, aControl.PauseEvents, 2)
		require.Len(t, cControl.PauseEvents, 2)
		for i := range aControl.PauseEvents {
			require.Equal(t, normalize(aControl.PauseEvents[i], a), normalize(cControl.PauseEvents[i], c), "ordinary pause lifecycle observable outputs unchanged")
			require.Equal(t, normalizeProjection(aControl.PauseExecutions[i], a), normalizeProjection(cControl.PauseExecutions[i], c), "ordinary pause lifecycle captured intermediate outputs unchanged")
		}
	}
	require.Equal(t, aBefore, aAfter, "ordinary A property result unchanged across registration")
	require.Equal(t, aAfter, cAfter, "ordinary A and C property results identical")
	require.NotEmpty(t, aAfter.ReturnData)
	t.Logf("SP2-18 ordinary captured SCR counts=%d/%d, property query gas remaining=%d", len(aProjection.Results), len(cProjection.Results), aAfter.GasRemaining)
	t.Logf("SP2-18 ordinary issuer sequence: A/C native token bytes identical; ordinary result/log projection %d/%d; property reads %d/%d/%d; family=%s registration=%t; six planted authority/admission records", len(aOut), len(cOut), len(aBefore.ReturnData), len(aAfter.ReturnData), len(cAfter.ReturnData), family, register)
}
