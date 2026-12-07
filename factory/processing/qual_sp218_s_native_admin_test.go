package processing

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// SP2-18, the adversarial half (CASE_LIST.md, dca0d106...), R6 and I5 on Lane
// E's corrected registering metachain, reused, not edited.

func qualSP218SNativeRecord(t *testing.T, r *qualSP238Registering, token string) []byte {
	t.Helper()
	account, err := r.w.node.user.GetExistingAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	data, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(token))
	require.NoError(t, err)
	require.NotEmpty(t, data, token)
	return data
}

func qualSP218SRefused(seen []string) bool {
	for _, line := range seen {
		if strings.HasPrefix(line, "signalError|") {
			return true
		}
	}
	return false
}

// R6: the native ESDT system contract's administration of the regulated token
// B through the ordinary call, by its issuer: special role, ownership
// transfer, pause, freeze, wipe. Each is refused and B's native record is
// byte-identical after it. The control: the same calls by the same issuer on
// its ordinary token A, issued in the same world, are applied (they change
// A's record or are accepted) - the refusal is the regulated token's, not the
// issuer's (B's manager is the reserved manager, L10246: role effects only
// through the protected request/effect contract).
func TestQualSP218SNativeAdministrationOfTheRegulatedTokenIsRefused(t *testing.T) {
	r := qualSP238RegisteringNew(t, core.FungibleESDT)
	// A is issued with the native properties the control calls need.
	properties := ""
	for _, p := range []string{"canFreeze", "canWipe", "canPause", "canChangeOwner"} {
		properties += "@" + hex.EncodeToString([]byte(p)) + "@" + hex.EncodeToString([]byte("true"))
	}
	_, err, seen := r.send(1000, qualSP218SIssue("OrdinaryA", "ORDA")+properties)
	require.NoError(t, err)
	a := qualSP218SIssued(t, seen, "ORDA")
	b := qualSP218SRegister(t, r)
	other := bytes.Repeat([]byte{0x5a}, 32)
	calls := func(token string) map[string]string {
		h := hex.EncodeToString([]byte(token))
		o := hex.EncodeToString(other)
		return map[string]string{
			"setSpecialRole":    "setSpecialRole@" + h + "@" + o + "@" + hex.EncodeToString([]byte(core.ESDTRoleLocalMint)),
			"pause":             "pause@" + h,
			"freeze":            "freeze@" + h + "@" + o,
			"wipe":              "wipe@" + h + "@" + o,
			"transferOwnership": "transferOwnership@" + h + "@" + o,
		}
	}
	// Ownership last, so that the other calls run while the issuer owns A.
	order := []string{"setSpecialRole", "pause", "freeze", "wipe", "transferOwnership"}
	for _, name := range order {
		record, count := qualSP218SNativeRecord(t, r, b), r.value("DRWA@registry@count")
		_, err, seen := r.send(0, calls(b)[name])
		require.NoError(t, err, name)
		require.True(t, qualSP218SRefused(seen), "%s on B refused: %q", name, seen)
		require.Equal(t, record, qualSP218SNativeRecord(t, r, b), "%s: B's native record unchanged", name)
		require.Equal(t, count, r.value("DRWA@registry@count"), name)
		denied := false
		for _, line := range seen {
			if strings.HasPrefix(line, "signalError|") {
				t.Logf("SP2-18 R6 %s on B: %s", name, line[strings.LastIndex(line, "|")+1:])
				// The refusal is the DRWA public-mutation denial's own
				// (vm/systemSmartContracts/drwaPublicCall.go, its only
				// source), not a native one such as the owner check.
				denied = denied || strings.HasSuffix(line, "|"+qualSP225Denied)
			}
		}
		require.True(t, denied, "%s on B: refused by the DRWA public-mutation denial: %q", name, seen)
	}

	// The same five calls on B made by B's actual owner, the reserved
	// manager (B's native record names it), straight into the metachain's
	// system VM as the other public-mutation tests of this package make them:
	// the native owner check passes for this caller, so only the DRWA denial
	// can refuse them. The positive control, the same direct call with the
	// one violated condition corrected - an ordinary token, by its owner -
	// is accepted by the native contract.
	manager := drwa.ReservedManagerAddress()
	require.Equal(t, manager, qualSP218SNativeRecordOwner(t, r, b), "B's native owner is the reserved manager")
	require.Equal(t, r.issuer, qualSP218SNativeRecordOwner(t, r, a), "A's native owner is the issuer")
	direct := func(caller []byte, token, name string) *vmcommon.VMOutput {
		parts := strings.Split(calls(token)[name], "@")
		input := qualSP225ESDTCall(parts[0])
		input.CallerAddr = bytes.Clone(caller)
		for _, argument := range parts[1:] {
			decoded, err := hex.DecodeString(argument)
			require.NoError(t, err)
			input.Arguments = append(input.Arguments, decoded)
		}
		output, err := r.w.node.system.RunSmartContractCall(input)
		require.NoError(t, err, name)
		return output
	}
	for _, name := range order {
		record := qualSP218SNativeRecord(t, r, b)
		output := direct(manager, b, name)
		require.Equal(t, vmcommon.UserError, output.ReturnCode, "%s on B by its owner", name)
		require.Equal(t, qualSP225Denied, output.ReturnMessage, "%s on B by its owner: the DRWA denial refuses it", name)
		require.Equal(t, record, qualSP218SNativeRecord(t, r, b), "%s: B's native record unchanged", name)
		control := direct(r.issuer, a, name)
		require.Equal(t, vmcommon.Ok, control.ReturnCode, "%s on A by its owner: accepted (%s)", name, control.ReturnMessage)
	}
	applied := 0
	for _, name := range order {
		record := qualSP218SNativeRecord(t, r, a)
		_, err, seen := r.send(0, calls(a)[name])
		require.NoError(t, err, name)
		if !qualSP218SRefused(seen) {
			applied++
		} else {
			t.Logf("SP2-18 R6 control %s on A refused natively: %q", name, seen)
		}
		t.Logf("SP2-18 R6 control %s on A: record changed=%t", name, !bytes.Equal(record, qualSP218SNativeRecord(t, r, a)))
	}
	require.Equal(t, len(order), applied, "every control call on the ordinary token is applied")
	require.Equal(t, other, qualSP218SNativeRecordOwner(t, r, a), "A's ownership moved: the control ran")
}

func qualSP218SNativeRecordOwner(t *testing.T, r *qualSP238Registering, token string) []byte {
	t.Helper()
	record := &systemSmartContracts.ESDTDataV2{}
	require.NoError(t, r.w.source.ProtoMarshalizer.Unmarshal(record, qualSP218SNativeRecord(t, r, token)))
	return record.OwnerAddress
}

// I5: B's registration sent again by the same issuer after it issued C: the
// intent is consumed, nothing more happens (the registration's own rule, as
// Lane E's test has it before C); A's and C's native records and
// classification are unaffected; the registry still has one member.
func TestQualSP218SRepeatedRegistrationLeavesTheOrdinaryTokensAlone(t *testing.T) {
	r := qualSP238RegisteringNew(t, core.FungibleESDT)
	_, err, seen := r.send(1000, qualSP218SIssue("OrdinaryA", "ORDA"))
	require.NoError(t, err)
	a := qualSP218SIssued(t, seen, "ORDA")
	qualSP218SRegister(t, r)
	_, err, seen = r.send(1000, qualSP218SIssue("OrdinaryC", "ORDC"))
	require.NoError(t, err)
	c := qualSP218SIssued(t, seen, "ORDC")
	before := map[string][]byte{a: qualSP218SNativeRecord(t, r, a), c: qualSP218SNativeRecord(t, r, c)}
	last, err, seen := r.send(1000, r.registrationCall())
	require.NoError(t, err)
	require.Equal(t, 0, last)
	for _, line := range seen {
		require.False(t, strings.HasPrefix(line, "upgradeProperties|"), "no second token is created: %q", line)
	}
	require.Equal(t, drwaBuilders.U64(1), r.value("DRWA@registry@count"))
	for id, record := range before {
		require.Equal(t, record, qualSP218SNativeRecord(t, r, id), id)
		regulated, err := r.w.node.owner.ClassifyToken([]byte(id))
		require.NoError(t, err)
		require.False(t, regulated, id)
		require.Empty(t, r.value("DRWA@registry@member@"+id), id)
	}
}
