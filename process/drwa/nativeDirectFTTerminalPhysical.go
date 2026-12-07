package drwa

import (
	"bytes"
	"encoding/hex"
	"math"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
)

const (
	directFTSettlementResult = "DRWASettlementReceipt"
	directFTRefundResult     = "DRWARefundEnvelope"
)

// Owner215 selects the structural direction only. These limits must come
// from the independently admitted P4/P6 resource owner; no defaults.
type directFTTerminalLimits struct {
	dataBytes, baselineBytes int
}

type directFTTerminalRecord struct {
	kind               string
	effect, context    []byte
	destination        SourceReceiptCoordinates
	baseline, refundTo []byte
}

func directFTTerminalKind(kind string) bool {
	return kind == directFTSettlementResult || kind == directFTRefundResult
}

func (r directFTTerminalRecord) fields(codec *registrationRecords, limits directFTTerminalLimits) ([][]byte, error) {
	if codec == nil || check.IfNil(codec.hasher) || !directFTTerminalKind(r.kind) ||
		limits.dataBytes <= 0 || limits.baselineBytes <= 0 || limits.baselineBytes > limits.dataBytes ||
		len(r.effect) != codec.hasher.Size() || len(r.context) != codec.hasher.Size() {
		return nil, errValueEffectCompletion
	}
	fields := [][]byte{{1}, r.effect, r.context, r.destination.appendTo(nil)}
	if r.kind == directFTSettlementResult {
		if len(r.baseline) != 0 || len(r.refundTo) != 0 {
			return nil, errValueEffectCompletion
		}
		return append(fields, []byte("SETTLED")), nil
	}
	if len(r.baseline) == 0 || len(r.baseline) > limits.baselineBytes ||
		len(r.refundTo) != len(core.SystemAccountAddress) {
		return nil, errValueEffectCompletion
	}
	return append(fields, r.baseline, r.refundTo), nil
}

// encodeDirectFTTerminal is an inert structure codec, not a result producer.
// No header, result membership, source effect, resource or authority is
// established by a successful encoding or decoding.
func encodeDirectFTTerminal(codec *registrationRecords, record directFTTerminalRecord, limits directFTTerminalLimits) ([]byte, error) {
	fields, err := record.fields(codec, limits)
	if err != nil {
		return nil, err
	}
	return encodeDirectFTTerminalFields(record.kind, fields, limits.dataBytes)
}

// The sole field encoding is also used by non-admitting structural KATs.
func encodeDirectFTTerminalFields(kind string, fields [][]byte, maxDataBytes int) ([]byte, error) {
	size := len(kind)
	for _, field := range fields {
		if size >= maxDataBytes || len(field) > (maxDataBytes-size-1)/2 {
			return nil, errValueEffectCompletion
		}
		size += 1 + 2*len(field)
	}
	raw := make([]byte, 0, size)
	raw = append(raw, kind...)
	for _, field := range fields {
		raw = append(raw, '@')
		raw = hex.AppendEncode(raw, field)
	}
	return raw, nil
}

func decodeDirectFTTerminal(codec *registrationRecords, raw []byte, limits directFTTerminalLimits) (directFTTerminalRecord, error) {
	var none directFTTerminalRecord
	if limits.dataBytes <= 0 || len(raw) > limits.dataBytes {
		return none, errValueEffectCompletion
	}
	kind, tail, found := bytes.Cut(raw, []byte{'@'})
	if !found || !directFTTerminalKind(string(kind)) {
		return none, errValueEffectCompletion
	}
	count := 5
	if string(kind) == directFTRefundResult {
		count = 6
	}
	fields := make([][]byte, count)
	for i := range fields {
		part, rest, more := bytes.Cut(tail, []byte{'@'})
		if more != (i < count-1) || len(part) == 0 {
			return none, errValueEffectCompletion
		}
		decoded, err := hex.DecodeString(string(part))
		if err != nil || hex.EncodeToString(decoded) != string(part) {
			return none, errValueEffectCompletion
		}
		fields[i], tail = decoded, rest
	}
	if !bytes.Equal(fields[0], []byte{1}) || len(fields[3]) != 24 {
		return none, errValueEffectCompletion
	}
	record := directFTTerminalRecord{kind: string(kind), effect: fields[1], context: fields[2],
		destination: sourceReceiptCoordinates(fields[3])}
	if count == 5 {
		if !bytes.Equal(fields[4], []byte("SETTLED")) {
			return none, errValueEffectCompletion
		}
	} else {
		record.baseline, record.refundTo = fields[4], fields[5]
	}
	canonical, err := encodeDirectFTTerminal(codec, record, limits)
	if err != nil || !bytes.Equal(canonical, raw) {
		return none, errValueEffectCompletion
	}
	return record, nil
}

// boundDirectFTTerminalOriginal checks the original and immutable association
// against the enclosing native result; it does not establish producer
// membership, source custody, continuation funding or canonical finality.
// Those are independent actual owners, not inferred from a recognizable SCR.
func boundDirectFTTerminalOriginal(record directFTTerminalRecord, source *directFTSourceRecord,
	original *nativeTx.Transaction, originalHash []byte, result *smartContractResult.SmartContractResult,
	executedDestination SourceReceiptCoordinates) bool {
	if source == nil || original == nil || result == nil || !directFTTerminalKind(record.kind) ||
		source.identity.class != directFTKind || source.roles.Guarded || source.roles.Relayed ||
		len(source.roles.Guardian) != 0 || len(source.roles.Relayer) != 0 ||
		!bytes.Equal(source.roles.FeePayer, source.roles.Sender) ||
		!bytes.Equal(originalHash, source.roles.OriginalHash) ||
		!bytes.Equal(original.SndAddr, source.roles.Sender) || !bytes.Equal(original.RcvAddr, source.destination) ||
		len(original.GuardianAddr) != 0 || len(original.RelayerAddr) != 0 ||
		!bytes.Equal(record.effect, source.identity.effect) || !bytes.Equal(record.context, source.contextHash) ||
		!bytes.Equal(result.OriginalTxHash, originalHash) || !bytes.Equal(result.PrevTxHash, originalHash) ||
		!bytes.Equal(result.SndAddr, source.destination) || !bytes.Equal(result.RcvAddr, source.roles.Sender) ||
		original.Value == nil || original.Value.Sign() != 0 || result.Value == nil || result.Value.Sign() != 0 ||
		result.CallType != vmdata.DirectCall || result.GasPrice != original.GasPrice ||
		record.destination != executedDestination || executedDestination.Shard == source.origin.Shard {
		return false
	}
	if record.kind == directFTSettlementResult {
		return original.Nonce != math.MaxUint64 && result.Nonce == original.Nonce+1
	}
	return result.Nonce == original.Nonce && bytes.Equal(record.refundTo, source.roles.Sender)
}

// bindDirectFTTerminalResult is the structural handoff for the sole actual
// recipient/V2 outcome owner. That owner must already have the real native
// output/rollback decision and selected continuation resources. For a return
// it supplies the single existing baseline error-return result, not another
// result or a reconstructed transfer. Only Data is replaced; in particular
// the native ReturnMessage, payer accounting and other fields stay owned by
// the existing result producer. This function does not publish/terminalize.
func bindDirectFTTerminalResult(codec *registrationRecords, effect *recipientSourceEffectBinding, kind string,
	executedDestination SourceReceiptCoordinates, baseline *smartContractResult.SmartContractResult,
	limits directFTTerminalLimits) ([]byte, error) {
	if effect == nil || effect.item == nil || effect.item.membership == nil ||
		effect.record == nil || baseline == nil {
		return nil, errValueEffectCompletion
	}
	m := effect.item.membership
	source := effect.record
	if m.owner == nil || m.original == nil || m.consumer != executedDestination.Shard ||
		m.producer != source.origin.Shard || !bytes.Equal(effect.identity.effect, source.identity.effect) ||
		!bytes.Equal(effect.identity.commitment, source.identity.commitment) {
		return nil, errValueEffectCompletion
	}
	record := directFTTerminalRecord{kind: kind, effect: source.identity.effect,
		context: source.contextHash, destination: executedDestination}
	if kind == directFTRefundResult {
		record.baseline, record.refundTo = baseline.Data, source.roles.Sender
	}
	if !boundDirectFTTerminalOriginal(record, source, m.original, m.originalHash, baseline, executedDestination) {
		return nil, errValueEffectCompletion
	}
	return encodeDirectFTTerminal(codec, record, limits)
}
