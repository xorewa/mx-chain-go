package processing

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Lane I item 3 (Round 57), receipt equality, the positive metachain case
// (test only): the bootstrap intent and the registration (the two-
// transaction admission of SP2-38: DRWARegisterBootstrapIntent, then
// DRWARegisterToken with the native issuing cost) in one block, through the
// production route, on a fresh metachain node and on nodes restarted into
// the metachain at a later epoch over the same committed chain. The world's
// registration inputs (qualSP238RegisteringOn: the PLANTED authority heads,
// decision, standing and contract item, each named) are committed as block
// 3 of that chain on every node alike.
func TestQualR57ReceiptMetaRegistrationMatchesFresh(t *testing.T) {
	qualSP238FixedIssuerSeed = bytes.Repeat([]byte{0x5a}, 32)
	t.Cleanup(func() { qualSP238FixedIssuerSeed = nil })
	register := func(t *testing.T, n *r57LeaseNode) []r57LeaseOutcome {
		r := &qualSP238Registering{t: t, w: n.w}
		identity := n.w.node.pcf.drwaInitialPlaneIdentity()
		require.NotNil(t, identity)
		qualSP238RegisteringOn(t, r, identity.Domain(), core.FungibleESDT, true)
		n.extendChain(t)
		require.NoError(t, n.w.node.owner.BeginExecution())
		return n.operateBlock(t, qualSP238BlockTime, []r57LeaseTx{
			{key: r.key, nonce: 0, gas: sp267GasLimit, call: r.intentCall()},
			{key: r.key, nonce: 1, value: 1000, gas: sp267GasLimit, call: r.registrationCall()},
		})
	}
	for _, restart := range r57Restarts {
		t.Run(restart.name, func(t *testing.T) {
			fresh := r57NewLeaseNode(t, false, core.MetachainShardId, r57Epoch)
			restarted := r57NewLeaseNode(t, true, restart.from, r57Epoch)
			require.False(t, fresh.source.history.persisted)
			require.True(t, restarted.source.history.persisted)
			freshOutcomes := register(t, fresh)
			restartedOutcomes := register(t, restarted)
			require.Len(t, freshOutcomes, 2)
			for i := range freshOutcomes {
				f, r := freshOutcomes[i], restartedOutcomes[i]
				require.NoError(t, f.gate, "the fresh gate accepts")
				require.NoError(t, r.gate, "the persisted gate accepts")
				require.Positive(t, f.gateReads)
				require.Positive(t, r.gateReads, "the persisted gate reads committed block 1")
				require.Empty(t, f.processErr)
				for _, o := range []r57LeaseOutcome{f, r} {
					r57RequireRegistrationStep(t, i, o)
				}
				require.Equal(t, f, r, "transaction %d", i)
			}
			require.Positive(t, freshOutcomes[1].opReads, "the fresh registration's gate reads the history")
			require.Positive(t, restartedOutcomes[1].opReads, "the registration's gate reads the persisted history")
		})
	}
}

// r57RequireRegistrationStep is each transaction's outcome as measured on
// the fresh node. Intent (0): ok; the forwarder receives no SCR; one
// writeLog log and one completedTxEvent; fee 59999999 (developer fee 0); refunded gas 0.
// Registration (1): ok; one forwarder call carrying exactly three SCRs (the
// DRWARegistryDelta of the token to the system account of execution shards
// 0, 1 and 2, value 0); the logs upgradeProperties (naming the created
// TOKEN-xxxxxx), ESDTSetBurnRoleForAll, ESDTSetTokenType,
// ESDTUnSetBurnRoleForAll and writeLog, in that order; fee 59819999
// (developer fee 0); refunded gas 0. Never a signalError.
func r57RequireRegistrationStep(t *testing.T, step int, o r57LeaseOutcome) {
	t.Helper()
	require.Equal(t, 0, o.last)
	require.Equal(t, []r57ReturnCode{{code: vmcommon.Ok}}, o.returnCodes, "step %d", step)
	var scrs [][]byte
	for _, forwarded := range o.r57Kind("forwarder") {
		scrs = append(scrs, forwarded.scrs...)
	}
	var identifiers []string
	var entries []r57LogEntry
	for _, observation := range o.r57Kind("log") {
		for _, entry := range observation.logs {
			identifiers = append(identifiers, string(entry.identifier))
			entries = append(entries, entry)
		}
	}
	require.NotContains(t, identifiers, core.SignalErrorOperation, "step %d is accepted", step)
	fees := o.r57Kind("fee")
	require.Len(t, fees, 1)
	refunds := o.r57Kind("refund")
	require.Len(t, refunds, 1)
	require.NotNil(t, refunds[0].refund)
	require.Zero(t, *refunds[0].refund, "step %d refunded gas", step)
	switch step {
	case 0:
		require.Empty(t, scrs, "the intent forwards no SCR")
		require.Equal(t, []string{core.WriteLogIdentifier, core.CompletedTxEventIdentifier}, identifiers)
		require.Equal(t, []*big.Int{big.NewInt(59_999_999), big.NewInt(0)}, fees[0].amounts)
	case 1:
		require.Len(t, o.r57Kind("forwarder"), 1, "one forwarder call")
		require.Equal(t, []string{"upgradeProperties", "ESDTSetBurnRoleForAll", "ESDTSetTokenType", "ESDTUnSetBurnRoleForAll",
			core.WriteLogIdentifier}, identifiers, "the native creator's events, then the transaction's log")
		require.NotEmpty(t, entries[0].topics)
		token := string(entries[0].topics[0])
		require.Regexp(t, "^TOKEN-[0-9a-f]{6}$", token, "the created token")
		// Exactly three SCRs: the registry delta to the system account of
		// each execution shard 0, 1 and 2, in that order, no value.
		require.Len(t, scrs, 3, "the registration forwards the registry delta to each of the three execution shards")
		for shard, raw := range scrs {
			scr := &smartContractResult.SmartContractResult{}
			require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(scr, raw))
			receiver := bytes.Repeat([]byte{0xff}, 32)
			receiver[31] = byte(shard)
			require.Equal(t, receiver, scr.RcvAddr, "SCR %d receiver", shard)
			require.Zero(t, scr.Value.Sign(), "SCR %d value", shard)
			require.True(t, bytes.HasPrefix(scr.Data, []byte("DRWARegistryDelta@"+hex.EncodeToString([]byte(token))+"@")),
				"SCR %d data %.80q", shard, scr.Data)
		}
		require.Equal(t, []*big.Int{big.NewInt(59_819_999), big.NewInt(0)}, fees[0].amounts)
	default:
		require.Failf(t, "unexpected step", "%d", step)
	}
}
