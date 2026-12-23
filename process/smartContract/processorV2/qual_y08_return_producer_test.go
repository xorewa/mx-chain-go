//go:build drwa_y08_measurement_qualification

package processorV2

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// TEST-ONLY producer trace. It proves which native error path can construct
// token bytes; it does not create a DRWA return carrier or claim a return.
func TestQualY08TestOnlyV2ErrorProducerHasNoEnvelopeTokenReturn(t *testing.T) {
	w, tx, _, _ := claudeAcceptDestinationWorld(t)
	token := []byte("COIN-abcdef")
	quantity := bytes.Repeat([]byte{0xff}, 32)
	ordinary := []byte(core.BuiltInFunctionESDTTransfer + "@" + hex.EncodeToString(token) + "@" + hex.EncodeToString(quantity))
	tx.Data = ordinary
	ordinaryHash := w.hash(tx)
	ordinaryReturn, ordinaryFee := w.sc.createSCRsWhenError(nil, ordinaryHash, tx, "userError", []byte("synthetic denial"), 0)
	require.NotNil(t, ordinaryReturn)
	require.NotNil(t, ordinaryFee)
	require.True(t, bytes.HasPrefix(ordinaryReturn.Data, ordinary))
	require.Equal(t, tx.SndAddr, ordinaryReturn.RcvAddr)
	require.Zero(t, ordinaryReturn.Value.Sign())

	tx.Data = []byte("DRWARegulatedValueEnvelope@01")
	envelopeHash := w.hash(tx)
	envelopeReturn, envelopeFee := w.sc.createSCRsWhenError(nil, envelopeHash, tx, "userError", []byte("synthetic denial"), 0)
	require.NotNil(t, envelopeReturn)
	require.NotNil(t, envelopeFee)
	require.False(t, bytes.Contains(envelopeReturn.Data, ordinary))
	require.False(t, bytes.Contains(envelopeReturn.Data, token))
	require.Equal(t, tx.SndAddr, envelopeReturn.RcvAddr)
	require.Equal(t, envelopeHash, envelopeReturn.PrevTxHash)
	require.Equal(t, big.NewInt(0), envelopeReturn.Value)
	t.Logf("Y08_RETURN_PROOF native_ordinary_payload_bytes=%d envelope_error_payload_bytes=%d envelope_token_return=false producer=V2_createSCRsWhenError", len(ordinaryReturn.Data), len(envelopeReturn.Data))
}

// TEST-ONLY post-rollback refusal fixture. The normal V2 error path is used
// with a cross-shard incoming SCR; no recipient route or carrier is installed.
func TestQualY08TestOnlyV2PostRollbackEnvelopeReturnIsNotExported(t *testing.T) {
	token := []byte("COIN-abcdef")
	quantity := bytes.Repeat([]byte{0xff}, 32)
	ordinary := []byte(core.BuiltInFunctionESDTTransfer + "@" + hex.EncodeToString(token) + "@" + hex.EncodeToString(quantity))
	for _, tc := range []struct {
		name      string
		envelope  bool
		forwarded int
		hasToken  bool
	}{
		{name: "ordinary_native_transfer", forwarded: 1, hasToken: true},
		{name: "regulated_envelope", envelope: true, forwarded: 0, hasToken: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, tx, _, _ := claudeAcceptDestinationWorld(t)
			require.NoError(t, w.sc.builtInFunctions.Add(core.BuiltInFunctionESDTTransfer, &mock.BuiltInFunctionStub{}))
			data := ordinary
			originalHash := bytes.Repeat([]byte{0x91}, w.sc.hasher.Size())
			if tc.envelope {
				frame := func(fields ...[]byte) []byte {
					encoded, err := batch.New(fields...).Marshal()
					require.NoError(t, err)
					return encoded
				}
				u32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
				u64 := func(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
				origin := frame(u32(w.coord.ComputeId(tx.SndAddr)), u32(9), u64(17), u64(21), originalHash, u64(0))
				context := frame([]byte("DRWA/VALUE_CONTEXT/experimental1"), u32(1), w.sc.hasher.Compute("test-only-effect"),
					[]byte("DIRECT_TRANSFER"), origin, token, u32(uint32(core.Fungible)), u64(0), quantity, nil,
					tx.SndAddr, tx.RcvAddr, u64(4), []byte("gated-direct"), nil, w.sc.hasher.Compute("test-only-price"),
					u64(100), u64(10), u64(10), u64(10), nil)
				wire := frame([]byte("DRWA/VALUE_ENVELOPE/experimental1"), u32(1), ordinary, context, nil)
				data = []byte(fmt.Sprintf("DRWARegulatedValueEnvelope@%x", wire))
				name, args, err := w.sc.argsParser.ParseCallData(string(data))
				require.NoError(t, err)
				require.Equal(t, "DRWARegulatedValueEnvelope", name)
				require.Equal(t, [][]byte{wire}, args)
			}
			incoming := &smartContractResult.SmartContractResult{
				Nonce: tx.Nonce, Value: big.NewInt(0), SndAddr: tx.SndAddr, RcvAddr: tx.RcvAddr,
				Data: data, GasPrice: tx.GasPrice, GasLimit: tx.GasLimit,
				OriginalTxHash: originalHash, PrevTxHash: originalHash,
			}
			hash, err := core.CalculateHash(w.sc.marshalizer, w.sc.hasher, incoming)
			require.NoError(t, err)
			account, err := w.db.LoadAccount(w.recipient)
			require.NoError(t, err)
			initial := []byte("test-only-existing-storage")
			require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(initial, []byte{2}))
			require.NoError(t, w.db.SaveAccount(account))
			_, err = w.db.Commit()
			require.NoError(t, err)
			rootBefore, err := w.db.RootHash()
			require.NoError(t, err)
			snapshot := w.db.JournalLen()
			marker := []byte("test-only-denied-credit")
			account, err = w.db.LoadAccount(w.recipient)
			require.NoError(t, err)
			require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(marker, []byte{1}))
			require.NoError(t, w.db.SaveAccount(account))
			require.Greater(t, w.db.JournalLen(), snapshot)

			err = w.sc.ProcessIfError(nil, hash, incoming, "userError", []byte("synthetic denial"), snapshot, 0)
			require.NoError(t, err)
			rootAfter, err := w.db.RootHash()
			require.NoError(t, err)
			require.Equal(t, rootBefore, rootAfter, "destination account journal restored")
			value, _, err := w.account(w.recipient).RetrieveValue(marker)
			require.NoError(t, err)
			require.Empty(t, value)
			value, _, err = w.account(w.recipient).RetrieveValue(initial)
			require.NoError(t, err)
			require.Equal(t, []byte{2}, value)
			require.Len(t, w.forwarded, tc.forwarded)
			baseline, fee := w.sc.createSCRsWhenError(nil, hash, incoming, "userError", []byte("synthetic denial"), 0)
			baselineHash, err := core.CalculateHash(w.sc.marshalizer, w.sc.hasher, baseline)
			require.NoError(t, err)
			require.Equal(t, incoming.OriginalTxHash, baseline.OriginalTxHash)
			require.Equal(t, hash, baseline.PrevTxHash)
			require.Equal(t, incoming.SndAddr, baseline.RcvAddr)
			require.Equal(t, incoming.RcvAddr, baseline.SndAddr)
			require.Zero(t, baseline.Value.Sign())
			require.Equal(t, tc.hasToken, bytes.HasPrefix(baseline.Data, ordinary))
			require.Len(t, w.fees, 1)
			require.Equal(t, fee, w.fees[0], "existing error-path economic fee")
			if tc.forwarded != 0 {
				require.Equal(t, baseline, w.forwarded[0], "entire ordinary result is unchanged")
			} else {
				require.True(t, w.sc.isInformativeTxHandler(baseline))
			}
			t.Logf("Y08_R3_POST_ROLLBACK input=%s envelope_hash=%x result_hash=%x data=%s value=%s gas_limit=%d gas_price=%d nonce=%d call_type=%d returned_token=%t exported_results=%d fee=%s root_restored=%t", tc.name, hash, baselineHash, baseline.Data, baseline.Value.String(), baseline.GasLimit, baseline.GasPrice, baseline.Nonce, baseline.CallType, tc.hasToken, len(w.forwarded), w.fees[0].String(), bytes.Equal(rootBefore, rootAfter))
		})
	}
}
