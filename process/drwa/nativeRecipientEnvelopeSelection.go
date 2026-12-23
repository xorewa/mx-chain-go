package drwa

import (
	"bytes"
	"encoding/binary"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

const recipientEnvelopeKind = "DRWARegulatedValueEnvelope"
const recipientEnvelopeTag = "DRWA/VALUE_ENVELOPE/experimental1"

type recipientEnvelopeSelection struct {
	effect, originalHash, token, source, destination, price []byte
	quantity                                                *big.Int
	sourceShard, sourceEpoch                                uint32
	sourceNonce, sourceRound, cebEpoch                      uint64
	pendingReason                                           string // empty only when all six checks pass
}

// selectRecipientEnvelope performs A3 without binding a production route.
// Checks 1-4 have the exact ordinary `(false, nil)` disposition. Checks 5-6
// select an authenticated result and leave the reason for durable PENDING.
// The caller supplies B1's map for the current committed block and the actual
// incoming miniblock hash; neither can be inferred from the SCR's name.
func selectRecipientEnvelope(scr *smartContractResult.SmartContractResult, miniHash []byte,
	projection map[string]recipientEnvelopeOrigin, codec *registrationRecords,
	parser process.ArgumentsParser, shards sharding.Coordinator,
	classified func([]byte) (bool, error)) (bool, *recipientEnvelopeSelection, error) {
	if scr == nil || codec == nil || check.IfNil(parser) || check.IfNil(shards) || classified == nil {
		return false, nil, vm.DRWAConfigFault("recipient envelope selection")
	}
	name, args, err := parser.ParseCallData(string(scr.Data))
	if name != recipientEnvelopeKind {
		return false, nil, nil
	}
	if err != nil || len(args) != 1 {
		return false, nil, nil
	}
	fields, err := codec.unframeBatch(true, args[0], 5)
	if err != nil || string(fields[0]) != recipientEnvelopeTag || !bytes.Equal(fields[1], directFTU32(1)) || len(fields[4]) != 0 {
		return false, nil, nil
	}
	context, err := codec.unframeBatch(true, fields[3], 21)
	if err != nil || string(context[0]) != directFTContextTag || !bytes.Equal(context[1], directFTU32(1)) ||
		len(context[2]) != codec.hasher.Size() || string(context[3]) != directFTKind ||
		!vmcommon.ValidateToken(context[5]) ||
		!bytes.Equal(context[6], directFTU32(uint32(core.Fungible))) ||
		!bytes.Equal(context[7], certificateNumber(0)) || len(context[8]) == 0 || context[8][0] == 0 ||
		len(context[9]) != 0 || len(context[14]) != 0 || len(context[20]) != 0 ||
		len(context[15]) != codec.hasher.Size() || len(context[10]) != len(core.SystemAccountAddress) ||
		len(context[11]) != len(core.SystemAccountAddress) || len(context[12]) != 8 ||
		binary.BigEndian.Uint64(context[12]) == 0 || len(context[16]) != 8 || len(context[17]) != 8 ||
		len(context[18]) != 8 || len(context[19]) != 8 ||
		!bytes.Equal(context[13], []byte("gated-direct")) {
		return false, nil, nil
	}
	origin, err := codec.unframeBatch(true, context[4], 6)
	if err != nil || len(origin[0]) != 4 || len(origin[1]) != 4 || len(origin[2]) != 8 || len(origin[3]) != 8 ||
		len(origin[4]) != codec.hasher.Size() || !bytes.Equal(origin[5], certificateNumber(0)) {
		return false, nil, nil
	}
	sourceShard := binary.BigEndian.Uint32(origin[0])
	// 1: producer is an ordinary source holder in a different shard.
	if !bytes.Equal(scr.SndAddr, context[10]) || core.IsSmartContractAddress(scr.SndAddr) ||
		core.IsSystemAccountAddress(scr.SndAddr) || shards.ComputeId(scr.SndAddr) != sourceShard || sourceShard == shards.SelfId() {
		return false, nil, nil
	}
	// 2: recipient is the plain local holder.
	if !bytes.Equal(scr.RcvAddr, context[11]) || shards.ComputeId(scr.RcvAddr) != shards.SelfId() ||
		core.IsSmartContractAddress(scr.RcvAddr) || core.IsSystemAccountAddress(scr.RcvAddr) {
		return false, nil, nil
	}
	// 3: native zero-value, unrelayed, direct result. SCR has no GasLocked field.
	if scr.Value == nil || scr.Value.Sign() != 0 || len(scr.RelayerAddr) != 0 || scr.CallType != vmdata.DirectCall {
		return false, nil, nil
	}
	// 4: upstream hash fields and native payload decode-equality.
	if !bytes.Equal(scr.OriginalTxHash, origin[4]) || !bytes.Equal(scr.PrevTxHash, origin[4]) {
		return false, nil, nil
	}
	transfer, arguments, err := parser.ParseCallData(string(fields[2]))
	if err != nil || transfer != core.BuiltInFunctionESDTTransfer || len(arguments) != 2 ||
		!bytes.Equal(arguments[0], context[5]) || !bytes.Equal(arguments[1], context[8]) {
		return false, nil, nil
	}
	selected := &recipientEnvelopeSelection{effect: bytes.Clone(context[2]), originalHash: bytes.Clone(origin[4]),
		token: bytes.Clone(context[5]), source: bytes.Clone(context[10]), destination: bytes.Clone(context[11]),
		price: bytes.Clone(context[15]), quantity: new(big.Int).SetBytes(context[8]), sourceShard: sourceShard,
		sourceEpoch: binary.BigEndian.Uint32(origin[1]), sourceNonce: binary.BigEndian.Uint64(origin[2]),
		sourceRound: binary.BigEndian.Uint64(origin[3]), cebEpoch: binary.BigEndian.Uint64(context[12])}
	// 5: no ordinary fallthrough after the authenticated envelope checks.
	mapped, ok := projection[string(miniHash)]
	if !ok || mapped.producer != selected.sourceShard || mapped.epoch != selected.sourceEpoch ||
		mapped.nonce != selected.sourceNonce || mapped.round != selected.sourceRound {
		selected.pendingReason = "INTEGRITY"
		return true, selected, nil
	}
	// 6: classification absence waits on the token's activation head.
	regulated, err := classified(selected.token)
	if err != nil {
		return true, nil, vm.DRWALocalRecordFault("recipient classification", err)
	}
	if !regulated {
		selected.pendingReason = "CLASSIFICATION"
	}
	return true, selected, nil
}
