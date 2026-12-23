package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

const directFTSourceRecordPrefix = core.ProtectedKeyPrefix + "DRWA@valueEffect@experimental1@"

const (
	directFTKind       = "DIRECT_TRANSFER"
	directFTSourceTag  = "DRWA/VALUE_SOURCE/experimental1"
	directFTContextTag = "DRWA/VALUE_CONTEXT/experimental1"
	directFTOpenTag    = "DRWA/OPEN_EFFECT/experimental1"
)

// Owner204 physical limits have no defaults. This structure is not a
// registration or funding bound; P4 must select the actual values.
type directFTRecordLimits struct{ recordBytes, amountBytes int }

type directFTSourceRecord struct {
	identity                                                                         valueEffectIdentity
	roles                                                                            nativeValidation.NativeOriginalSourceFacts
	origin                                                                           SourceReceiptCoordinates
	destination                                                                      []byte
	cebEpoch                                                                         uint64
	quantity                                                                         *big.Int
	nativePayloadDigest, contextHash, fundingBinding, priceIdentity, receiptIdentity []byte
	destinationGas, successGas, refundGas, completionGas                             uint64
}

func boundedDirectFTCodec(codec *registrationRecords, limits directFTRecordLimits) (*registrationRecords, error) {
	if codec == nil || limits.recordBytes <= 0 || limits.amountBytes <= 0 || limits.amountBytes > limits.recordBytes {
		return nil, errDirectHolderRoute
	}
	bounded := *codec
	bounded.maxBytes = limits.recordBytes
	return &bounded, nil
}

func directFTSourceRecordKey(codec *registrationRecords, originalHash []byte) ([]byte, error) {
	if codec == nil || len(originalHash) != codec.hasher.Size() {
		return nil, errDirectHolderRoute
	}
	raw, err := codec.frameBatch(true, originalHash, certificateNumber(0))
	if err != nil {
		return nil, err
	}
	return append([]byte(directFTSourceRecordPrefix), codec.hasher.Compute(string(raw))...), nil
}

func directFTU32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
func directFTFlag(b bool) []byte {
	if b {
		return []byte{1}
	}
	return []byte{0}
}

func directFTSourceShape(c *registrationRecords, networkDomain []byte, r *directFTSourceRecord, limits directFTRecordLimits) bool {
	if r == nil || len(networkDomain) != c.hasher.Size() || r.identity.class != directFTKind ||
		!vmcommon.ValidateToken(r.identity.token) || r.cebEpoch == 0 || r.quantity == nil ||
		r.quantity.Sign() <= 0 || !supplyIntegerFits(r.quantity, limits.amountBytes) ||
		r.origin.Shard != r.roles.SourceShard || len(r.roles.OriginalHash) != c.hasher.Size() ||
		len(r.nativePayloadDigest) != c.hasher.Size() || len(r.priceIdentity) != c.hasher.Size() ||
		!bytes.Equal(r.receiptIdentity, r.roles.OriginalHash) ||
		len(r.roles.Sender) != len(core.SystemAccountAddress) || len(r.destination) != len(core.SystemAccountAddress) ||
		bytes.Equal(r.roles.Sender, r.destination) || core.IsSmartContractAddress(r.roles.Sender) ||
		core.IsSmartContractAddress(r.destination) || core.IsSystemAccountAddress(r.roles.Sender) || core.IsSystemAccountAddress(r.destination) {
		return false
	}
	if r.roles.Guarded != (len(r.roles.Guardian) == len(core.SystemAccountAddress)) ||
		(!r.roles.Guarded && len(r.roles.Guardian) != 0) ||
		r.roles.Relayed != (len(r.roles.Relayer) == len(core.SystemAccountAddress)) ||
		(!r.roles.Relayed && len(r.roles.Relayer) != 0) {
		return false
	}
	payer := r.roles.Sender
	if r.roles.Relayed {
		payer = r.roles.Relayer
	}
	return bytes.Equal(r.roles.FeePayer, payer)
}

// encodeDirectFTSourceRecord derives only the owner204 first direct-FT
// structure. It has no header, proof, credential or admission constructor.
// Its native caller must already have independently authenticated each fact.
func encodeDirectFTSourceRecord(codec *registrationRecords, networkDomain []byte,
	r *directFTSourceRecord, limits directFTRecordLimits) ([]byte, valueEffectIdentity, error) {
	var none valueEffectIdentity
	c, err := boundedDirectFTCodec(codec, limits)
	if err != nil || !directFTSourceShape(c, networkDomain, r, limits) {
		return nil, none, keepNodeLocalFault(err, errDirectHolderRoute)
	}
	b := c.frameBatch
	ver, family := directFTU32(1), directFTU32(uint32(core.Fungible))
	kind, zero := []byte(directFTKind), certificateNumber(0)
	token, ceb := r.identity.token, certificateNumber(r.cebEpoch)
	q := r.quantity.Bytes()
	semantic, err := b(true, []byte("DRWA/NORMALIZED_FT/experimental1"), ver, kind, token, family, zero, q,
		r.roles.Sender, r.destination, []byte{0})
	if err != nil {
		return nil, none, err
	}
	preimage, err := b(true, []byte("DRWA/EFFECT/DIRECT/v1"), networkDomain, r.roles.OriginalHash,
		zero, c.hasher.Compute(string(semantic)), ceb)
	if err != nil {
		return nil, none, err
	}
	effect := c.hasher.Compute(string(preimage))
	origin, err := b(true, directFTU32(r.origin.Shard), directFTU32(r.origin.Epoch),
		certificateNumber(r.origin.Nonce), certificateNumber(r.origin.Round), r.roles.OriginalHash, zero)
	if err != nil {
		return nil, none, err
	}
	context, err := b(true, []byte(directFTContextTag), ver, effect, kind, origin, token, family, zero, q, nil,
		r.roles.Sender, r.destination, ceb, []byte("gated-direct"), nil, r.priceIdentity,
		certificateNumber(r.destinationGas), certificateNumber(r.successGas), certificateNumber(r.refundGas),
		certificateNumber(r.completionGas), nil)
	if err != nil {
		return nil, none, err
	}
	preimage, err = b(true, []byte("DRWA/VALUE_CONTEXT/v1"), networkDomain, context)
	if err != nil {
		return nil, none, err
	}
	contextHash := c.hasher.Compute(string(preimage))
	terminal, err := b(true, []byte("VALUE_RESULT"), nil)
	if err != nil {
		return nil, none, err
	}
	open, err := b(true, []byte(directFTOpenTag), ver, effect, kind, token, family, origin, r.roles.Sender, ceb,
		contextHash, terminal, nil, []byte("PENDING"))
	if err != nil {
		return nil, none, err
	}
	roles, err := b(true, r.roles.OriginalHash, directFTU32(r.roles.SourceShard), r.roles.Sender,
		r.roles.Guardian, r.roles.Relayer, r.roles.FeePayer, directFTFlag(r.roles.Guarded), directFTFlag(r.roles.Relayed))
	if err != nil {
		return nil, none, err
	}
	// Reuse the existing funding binding grammar. Actual funding state and
	// retained price are independently read by both native owners.
	preimage, err = c.frame([]byte(carrierFundingTag), kind, effect)
	if err != nil {
		return nil, none, err
	}
	fundingBinding := c.hasher.Compute(string(preimage))
	funding, err := b(true, kind, effect, fundingBinding, r.priceIdentity)
	if err != nil {
		return nil, none, err
	}
	raw, err := b(true, []byte(directFTSourceTag), ver, open, context, r.nativePayloadDigest, roles, funding, r.receiptIdentity)
	if err != nil {
		return nil, none, err
	}
	preimage, err = b(true, []byte("DRWA/VALUE_SOURCE_COMMITMENT/experimental1"), networkDomain, raw)
	if err != nil {
		return nil, none, err
	}
	return raw, valueEffectIdentity{class: directFTKind, token: bytes.Clone(token), effect: effect,
		commitment: c.hasher.Compute(string(preimage))}, nil
}

// decodeDirectFTSourceRecord reconstructs the complete canonical record and
// verifies every nested field and immutable association. It does not establish
// existence at S, source debit, funding state, original membership or proof.
func decodeDirectFTSourceRecord(codec *registrationRecords, networkDomain, raw []byte,
	limits directFTRecordLimits) (*directFTSourceRecord, error) {
	c, err := boundedDirectFTCodec(codec, limits)
	if err != nil {
		return nil, err
	}
	f, err := c.unframeBatch(true, raw, 8)
	if err != nil {
		return nil, errors.Join(errDirectHolderRoute, vm.DRWAKeepClass(err, err))
	}
	if string(f[0]) != directFTSourceTag {
		return nil, errDirectHolderRoute
	}
	context, err := c.unframeBatch(true, f[3], 21)
	if err != nil {
		return nil, err
	}
	origin, err := c.unframeBatch(true, context[4], 6)
	if err != nil {
		return nil, err
	}
	roles, err := c.unframeBatch(true, f[5], 8)
	if err != nil {
		return nil, err
	}
	funding, err := c.unframeBatch(true, f[6], 4)
	if err != nil {
		return nil, err
	}
	for _, field := range [][]byte{origin[2], origin[3], context[12], context[16], context[17], context[18], context[19]} {
		if len(field) != 8 {
			return nil, errDirectHolderRoute
		}
	}
	if len(origin[0]) != 4 || len(origin[1]) != 4 || len(roles[1]) != 4 ||
		len(roles[6]) != 1 || roles[6][0] > 1 || len(roles[7]) != 1 || roles[7][0] > 1 ||
		len(context[8]) == 0 || len(context[8]) > limits.amountBytes || context[8][0] == 0 {
		return nil, errDirectHolderRoute
	}
	u64 := binary.BigEndian.Uint64
	u32 := binary.BigEndian.Uint32
	r := &directFTSourceRecord{identity: valueEffectIdentity{class: directFTKind, token: bytes.Clone(context[5])},
		origin: SourceReceiptCoordinates{Shard: u32(origin[0]), Epoch: u32(origin[1]), Nonce: u64(origin[2]), Round: u64(origin[3])},
		roles: nativeValidation.NativeOriginalSourceFacts{OriginalHash: roles[0], SourceShard: u32(roles[1]), Sender: roles[2],
			Guardian: roles[3], Relayer: roles[4], FeePayer: roles[5], Guarded: roles[6][0] == 1, Relayed: roles[7][0] == 1},
		destination: context[11], cebEpoch: u64(context[12]), quantity: new(big.Int).SetBytes(context[8]),
		nativePayloadDigest: f[4], priceIdentity: funding[3], fundingBinding: funding[2], receiptIdentity: f[7],
		destinationGas: u64(context[16]), successGas: u64(context[17]), refundGas: u64(context[18]), completionGas: u64(context[19])}
	again, identity, err := encodeDirectFTSourceRecord(c, networkDomain, r, limits)
	if err != nil {
		return nil, errors.Join(errDirectHolderRoute, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(again, raw) {
		return nil, errDirectHolderRoute
	}
	open, err := c.unframeBatch(true, f[2], 13)
	if err != nil {
		return nil, err
	}
	r.contextHash, r.identity = bytes.Clone(open[9]), identity
	return r, nil
}
