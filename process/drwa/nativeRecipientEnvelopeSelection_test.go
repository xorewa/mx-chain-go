package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY08RecipientEnvelopeSixChecks(t *testing.T) {
	coord, err := sharding.NewMultiShardCoordinator(3, 2)
	require.NoError(t, err)
	address := func(shard uint32) []byte {
		for i := 1; i < 256; i++ {
			a := bytes.Repeat([]byte{1}, len(core.SystemAccountAddress))
			a[len(a)-1] = byte(i)
			if coord.ComputeId(a) == shard && !core.IsSmartContractAddress(a) {
				return a
			}
		}
		t.Fatal("address not found")
		return nil
	}
	source, destination := address(1), address(2)
	hasher := blake2b.NewBlake2b()
	codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: hasher, maxBytes: 8192}
	parser := smartContract.NewArgumentParser()
	original := hasher.Compute("original")
	mini := hasher.Compute("mini")
	frame := func(fields ...[]byte) []byte {
		b, e := codec.frameBatch(true, fields...)
		require.NoError(t, e)
		return b
	}
	origin := frame(directFTU32(1), directFTU32(9), certificateNumber(17), certificateNumber(21), original, certificateNumber(0))
	token, quantity := []byte("TOKEN-abcdef"), []byte{5}
	context := frame([]byte(directFTContextTag), directFTU32(1), hasher.Compute("effect"), []byte(directFTKind), origin,
		token, directFTU32(uint32(core.Fungible)), certificateNumber(0), quantity, nil, source, destination,
		certificateNumber(4), []byte("gated-direct"), nil, hasher.Compute("price"),
		certificateNumber(100), certificateNumber(10), certificateNumber(10), certificateNumber(10), nil)
	payload := []byte(fmt.Sprintf("ESDTTransfer@%x@%x", token, quantity))
	envelope := frame([]byte(recipientEnvelopeTag), directFTU32(1), payload, context, nil)
	scr := &smartContractResult.SmartContractResult{SndAddr: source, RcvAddr: destination, Value: big.NewInt(0),
		Data: []byte(fmt.Sprintf("%s@%x", recipientEnvelopeKind, envelope)), PrevTxHash: original,
		OriginalTxHash: original, CallType: vmdata.DirectCall}
	projection := map[string]recipientEnvelopeOrigin{string(mini): {producer: 1, epoch: 9, nonce: 17, round: 21}}
	selectIt := func(s *smartContractResult.SmartContractResult, p map[string]recipientEnvelopeOrigin,
		classify func([]byte) (bool, error)) (bool, *recipientEnvelopeSelection, error) {
		return selectRecipientEnvelope(s, mini, p, codec, parser, coord, classify)
	}
	yes := func([]byte) (bool, error) { return true, nil }
	selected, record, err := selectIt(scr, projection, yes)
	require.NoError(t, err)
	require.True(t, selected)
	require.Empty(t, record.pendingReason)
	for name, mutate := range map[string]func(*smartContractResult.SmartContractResult){
		"sender":        func(s *smartContractResult.SmartContractResult) { s.SndAddr = destination },
		"recipient":     func(s *smartContractResult.SmartContractResult) { s.RcvAddr = source },
		"value":         func(s *smartContractResult.SmartContractResult) { s.Value = big.NewInt(1) },
		"relayer":       func(s *smartContractResult.SmartContractResult) { s.RelayerAddr = source },
		"previous_hash": func(s *smartContractResult.SmartContractResult) { s.PrevTxHash = hasher.Compute("wrong") },
		"original_hash": func(s *smartContractResult.SmartContractResult) { s.OriginalTxHash = hasher.Compute("wrong") },
		"call_type":     func(s *smartContractResult.SmartContractResult) { s.CallType = vmdata.AsynchronousCall },
		"name":          func(s *smartContractResult.SmartContractResult) { s.Data = []byte("ordinary@00") },
		"fifth_field": func(s *smartContractResult.SmartContractResult) {
			s.Data = []byte(fmt.Sprintf("%s@%x", recipientEnvelopeKind,
				frame([]byte(recipientEnvelopeTag), directFTU32(1), payload, context, []byte{1})))
		},
		"payload_quantity": func(s *smartContractResult.SmartContractResult) {
			bad := []byte(fmt.Sprintf("ESDTTransfer@%x@%x", token, []byte{6}))
			s.Data = []byte(fmt.Sprintf("%s@%x", recipientEnvelopeKind,
				frame([]byte(recipientEnvelopeTag), directFTU32(1), bad, context, nil)))
		},
		"context_destination": func(s *smartContractResult.SmartContractResult) {
			bad := frame([]byte(directFTContextTag), directFTU32(1), hasher.Compute("effect"), []byte(directFTKind), origin,
				token, directFTU32(uint32(core.Fungible)), certificateNumber(0), quantity, nil, source, source,
				certificateNumber(4), []byte("gated-direct"), nil, hasher.Compute("price"),
				certificateNumber(100), certificateNumber(10), certificateNumber(10), certificateNumber(10), nil)
			s.Data = []byte(fmt.Sprintf("%s@%x", recipientEnvelopeKind,
				frame([]byte(recipientEnvelopeTag), directFTU32(1), payload, bad, nil)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			copy := *scr
			mutate(&copy)
			selected, record, err := selectIt(&copy, projection, yes)
			require.NoError(t, err)
			require.False(t, selected)
			require.Nil(t, record)
		})
	}
	selected, record, err = selectIt(scr, nil, yes)
	require.NoError(t, err)
	require.True(t, selected)
	require.Equal(t, "INTEGRITY", record.pendingReason)
	selected, record, err = selectIt(scr, projection, func([]byte) (bool, error) { return false, nil })
	require.NoError(t, err)
	require.True(t, selected)
	require.Equal(t, "CLASSIFICATION", record.pendingReason)
	selected, record, err = selectIt(scr, projection, func([]byte) (bool, error) { return false, errors.New("store") })
	require.True(t, selected)
	require.Nil(t, record)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
