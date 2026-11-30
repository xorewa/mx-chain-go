package drwa

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The relayer's fee and refund treatment at the destination of a relayed v3
// lease-bound original (Lane E: asserted nowhere before). The original is the
// relayed registration, activation or seal of lanetCases, processed on the
// metachain by NewMetaTxProcessor through ProcessTransactionWithDRWA.
//
// What the processor does, measured on Lane E's head 41c69f26e4:
//   - each of the three relayed originals measured here is refused (user
//     error); none of them is accepted, so there is no accepted relayed case
//     to measure;
//   - read from the code, not traced at run time: the refusal of a request
//     the node does not admit (metaProcess.go ProcessTransactionWithDRWA,
//     L126-142) goes through upstream's processIfTxErrorCrossShard
//     (process/transaction/baseProcess.go L309) and ProcessIfError
//     (processorV2/processV2.go L1517), whose createSCRsWhenError (L2305)
//     returns the value to the original sender and keeps ComputeTxFee as the
//     consumed fee;
//   - processForRelayerWhenError (L1673) acts only on a relayed SCR
//     (isRelayedSCR, L1764), not on a relayed v3 transaction, so no result is
//     created for the relayer, and no gas is refunded to it;
//   - the metachain holds no account for the relayer: its balance and nonce
//     there stay zero.
//
// The functions named above are byte-identical to upstream v2.1.9.

// lanetRelayerObservation is what the metachain did for the relayer.
type lanetRelayerObservation struct {
	Case            string    `json:"case"`
	Code            string    `json:"code"`
	Error           string    `json:"error"`
	TxFee           string    `json:"tx_full_fee"`
	Fees            string    `json:"accumulated_fees"`
	DevFees         string    `json:"developer_fees"`
	ToSender        int       `json:"results_to_original_sender"`
	ToSenderValue   string    `json:"value_to_original_sender"`
	ToRelayer       int       `json:"results_to_relayer"`
	Other           int       `json:"results_to_others"`
	RelayerBalance  [2]string `json:"relayer_balance_before_after"`
	RelayerNonce    [2]uint64 `json:"relayer_nonce_before_after"`
	RelayerIsSender bool      `json:"relayer_equals_sender"`
}

func lanetRelayerRun(t *testing.T, label string, build func(t *testing.T) *closingLeaseWorld) *lanetRelayerObservation {
	t.Helper()
	w := build(t)
	require.NotEmpty(t, w.tx.RelayerAddr, "a relayed v3 original")
	m := lanetMetaOf(t, w)
	relayerBefore, relayerNonceBefore := lanetAccount(t, w.store, w.tx.RelayerAddr)
	code, err := m.process(w.tx, w.receipt)
	relayerAfter, relayerNonceAfter := lanetAccount(t, w.store, w.tx.RelayerAddr)
	o := &lanetRelayerObservation{Case: label, Code: lanetCode(code), Error: lanetErr(err), TxFee: m.econ.ComputeTxFee(w.tx).String(),
		Fees: m.fees.GetAccumulatedFees().String(), DevFees: m.fees.GetDeveloperFees().String(),
		RelayerBalance:  [2]string{relayerBefore.String(), relayerAfter.String()},
		RelayerNonce:    [2]uint64{relayerNonceBefore, relayerNonceAfter},
		RelayerIsSender: bytes.Equal(w.tx.RelayerAddr, w.tx.SndAddr), ToSenderValue: "0"}
	sum := lanetBig(t, "0")
	for _, r := range m.results() {
		switch {
		case bytes.Equal(r.GetRcvAddr(), w.tx.SndAddr):
			o.ToSender++
			if r.GetValue() != nil {
				sum.Add(sum, r.GetValue())
			}
		case bytes.Equal(r.GetRcvAddr(), w.tx.RelayerAddr):
			o.ToRelayer++
		default:
			o.Other++
		}
	}
	o.ToSenderValue = sum.String()
	raw, jsonErr := json.Marshal(o)
	require.NoError(t, jsonErr)
	t.Log("LANETRELAYER " + string(raw))
	return o
}

// lanetRelayerPins are the measured values of each relayed original.
var lanetRelayerPins = map[string]lanetRelayerObservation{
	"registration/relayed": {Code: vmcommon.UserError.String(), Fees: "59994560", ToSender: 1, ToSenderValue: "1000"},
	"activation/relayed":   {Code: vmcommon.UserError.String(), Fees: "59996239", ToSender: 0, ToSenderValue: "0"},
	"seal/relayed":         {Code: vmcommon.UserError.String(), Fees: "59999291", ToSender: 0, ToSenderValue: "0"},
}

func TestQualLanetLeaseRelayerAtTheDestination(t *testing.T) {
	ran := 0
	for _, c := range lanetCases() {
		if !strings.HasSuffix(c.name, "/relayed") {
			continue
		}
		c := c
		ran++
		t.Run(c.name, func(t *testing.T) {
			o := lanetRelayerRun(t, c.name, c.world)
			pin, ok := lanetRelayerPins[c.name]
			require.True(t, ok, "a pin for %s", c.name)
			require.False(t, o.RelayerIsSender, "the relayer is a distinct account")
			require.Equal(t, pin.Code, o.Code, "every relayed original is refused")
			require.Empty(t, o.Error, "the refusal is no processor error")
			require.Equal(t, "60000000", o.TxFee, "the full fee of the original")
			require.Equal(t, pin.Fees, o.Fees, "the fee the metachain keeps")
			require.Equal(t, "0", o.DevFees, "no developer share for a refused original")
			require.Equal(t, pin.ToSender, o.ToSender, "results to the original sender")
			require.Equal(t, pin.ToSenderValue, o.ToSenderValue, "the value returned to the original sender")
			require.Zero(t, o.ToRelayer, "nothing is handed on to the relayer: no refund of gas or value")
			require.Zero(t, o.Other, "no result to anyone else")
			require.Equal(t, [2]string{"0", "0"}, o.RelayerBalance, "the metachain holds no relayer account")
			require.Equal(t, [2]uint64{0, 0}, o.RelayerNonce)
		})
	}
	require.Equal(t, 3, ran, "registration, activation and seal")
}
