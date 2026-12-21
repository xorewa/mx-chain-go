package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

const holderProfileKeyPrefix = core.ProtectedKeyPrefix + "DRWA@holderProfile@experimental1@"

// holderRecordCodec implements the approved entry-181 byte grammar. It is
// structural only: it neither supplies a policy schedule nor authenticates
// a current holder, committed predecessor, certificate or native origin.
type holderRecordCodec struct {
	native     *registrationRecords
	fieldBytes int
}

func newHolderRecordCodec(native *registrationRecords, fieldBytes int) (*holderRecordCodec, error) {
	if native == nil || check.IfNil(native.hasher) || check.IfNil(native.marshaller) ||
		native.hasher.Size() != 32 || native.maxBytes <= 0 || fieldBytes <= 0 || fieldBytes > native.maxBytes ||
		!bytes.Equal(native.hasher.Compute(""), blake2b.NewBlake2b().Compute("")) {
		return nil, ErrHolderDecisionAdmission
	}
	return &holderRecordCodec{native: native, fieldBytes: fieldBytes}, nil
}

func (c *holderRecordCodec) fields(raw []byte, count int) ([][]byte, error) {
	// Bounded nonallocating wire-shape preflight and exact native Batch
	// round trip; no second serializer or permissive protobuf decoder.
	if len(raw) == 0 || len(raw) > c.native.maxBytes {
		return nil, ErrHolderDecisionAdmission
	}
	n, err := registrationFrameFieldCount(raw, count, c.fieldBytes)
	if err != nil || n != count {
		return nil, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return c.native.unframeBatch(true, raw, count)
}

func (c *holderRecordCodec) frame(fields ...[]byte) ([]byte, error) {
	for _, field := range fields {
		if len(field) > c.fieldBytes {
			return nil, ErrHolderDecisionAdmission
		}
	}
	return c.native.frameBatch(true, fields...)
}

// profileKey is the wallet-scoped logical key. Physical pending and final
// profile allocation remains the separately selected H4-B integration.
func (c *holderRecordCodec) profileKey(holder []byte) ([]byte, error) {
	if len(holder) != len(core.SystemAccountAddress) {
		return nil, ErrHolderDecisionAdmission
	}
	key, err := c.frame(holder)
	if err != nil {
		return nil, err
	}
	return append([]byte(holderProfileKeyPrefix), key...), nil
}

func (c *holderRecordCodec) profileBody(controlEpoch uint64) ([]byte, error) {
	return c.frame([]byte{1}, binary.BigEndian.AppendUint64(nil, controlEpoch))
}

func (c *holderRecordCodec) readProfile(raw []byte) (uint64, error) {
	f, err := c.fields(raw, 2)
	if err != nil || !bytes.Equal(f[0], []byte{1}) || len(f[1]) != 8 {
		return 0, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return binary.BigEndian.Uint64(f[1]), nil
}

type holderDecisionRecord struct {
	class          HolderDecisionClass
	identity       holderFactorIdentity
	version        uint64
	authority      uint64
	commitment     []byte
	eligibility    holderEligibilityFact
	financialCrime holderFinancialCrimeFact
	// Populated only by the typed current FINAL reader, never by decoding.
	finalHeadDigest, finalCEBHash []byte
	// The actual native writer's identical authenticated history source
	// supplies these. Digests do not authenticate certificate bytes alone.
	finalCertificateHash, finalRequestDigest []byte
	sourceMustRemainEligible                 *bool
}

func holderBoolean(field []byte) (bool, error) {
	if len(field) != 1 || field[0] > 1 {
		return false, ErrHolderDecisionAdmission
	}
	return field[0] == 1, nil
}

// decision decodes only the exact body. In particular, canonicalFinal stays
// false: a structural body is never an authoritative readback on its own.
func (c *holderRecordCodec) decision(class HolderDecisionClass, raw []byte) (holderDecisionRecord, error) {
	var out holderDecisionRecord
	if !knownHolderDecisionClass(class) {
		return out, ErrHolderDecisionAdmission
	}
	count := 9
	if class == HolderEligibilityDecision {
		count = 14
	}
	f, err := c.fields(raw, count)
	if err != nil || !vmcommon.ValidateToken(f[0]) || len(f[1]) != len(core.SystemAccountAddress) ||
		len(f[2]) != 8 || len(f[3]) != 8 || len(f[4]) != 8 || len(f[count-2]) != 32 || len(f[count-1]) != 8 {
		return out, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	out.class = class
	out.identity = holderFactorIdentity{token: bytes.Clone(f[0]), holder: bytes.Clone(f[1]),
		cebEpoch: binary.BigEndian.Uint64(f[2]), holderControlEpoch: binary.BigEndian.Uint64(f[4])}
	out.version = binary.BigEndian.Uint64(f[3])
	out.commitment, out.authority = bytes.Clone(f[count-2]), binary.BigEndian.Uint64(f[count-1])
	if out.version == 0 || out.identity.cebEpoch == 0 {
		return holderDecisionRecord{}, ErrHolderDecisionAdmission
	}
	if class == HolderEligibilityDecision {
		if len(f[10]) != 8 || len(f[11]) != 8 {
			return holderDecisionRecord{}, ErrHolderDecisionAdmission
		}
		var flags [5]bool
		for i := range flags {
			flags[i], err = holderBoolean(f[5+i])
			if err != nil {
				return holderDecisionRecord{}, err
			}
		}
		start, end := binary.BigEndian.Uint64(f[10]), binary.BigEndian.Uint64(f[11])
		if end <= start {
			return holderDecisionRecord{}, ErrHolderDecisionAdmission
		}
		out.eligibility = holderEligibilityFact{identity: out.identity, mayHold: flags[0], maySend: flags[1], mayReceive: flags[2],
			transferLocked: flags[3], receiveLocked: flags[4], validFrom: start, validUntil: end}
		return out, nil
	}
	cleared, err := holderBoolean(f[5])
	if err != nil || len(f[6]) != 8 {
		return holderDecisionRecord{}, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	out.financialCrime = holderFinancialCrimeFact{identity: out.identity, cleared: cleared, clearanceValidUntil: binary.BigEndian.Uint64(f[6])}
	return out, nil
}

// validateWriteWindow consumes separately resolved lifetime limits. These
// are not supplied by a submitted decision and zero is not a default.
func (d holderDecisionRecord) validateWriteWindow(at, eligibilityCap, clearanceCap uint64) error {
	switch d.class {
	case HolderEligibilityDecision:
		f := d.eligibility
		if eligibilityCap > 0 && f.validFrom <= at && at <= f.validUntil && f.validUntil > f.validFrom &&
			f.validUntil-f.validFrom <= eligibilityCap {
			return nil
		}
	case HolderFinancialCrimeDecision:
		expiry := d.financialCrime.clearanceValidUntil
		if clearanceCap > 0 && expiry > at && expiry-at <= clearanceCap {
			return nil
		}
	}
	return ErrHolderDecisionAdmission
}

// decisionEnvelope decodes a specific logical key's outer value and body
// before any semantic/canonical check. It rejects cross-class, cross-holder
// and outer/body version mismatches rather than interpreting raw presence.
func (c *holderRecordCodec) decisionEnvelope(class HolderDecisionClass, token, holder, raw []byte) (holderDecisionRecord, error) {
	var none holderDecisionRecord
	key, err := HolderDecisionKey(class, token, holder)
	if err != nil {
		return none, err
	}
	f, err := c.fields(raw, 5)
	if err != nil || !bytes.Equal(f[0], key) || len(f[1]) != 8 || len(f[4]) != 32 {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	version := binary.BigEndian.Uint64(f[1])
	if version == 0 || (version == 1 && len(f[2]) != 0) || (version > 1 && len(f[2]) != 32) {
		return none, ErrHolderDecisionAdmission
	}
	d, err := c.decision(class, f[3])
	if err != nil || d.version != version || !bytes.Equal(d.identity.token, token) || !bytes.Equal(d.identity.holder, holder) {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	return d, nil
}

// writerDigest constructs the approved predecessor-bound preimage and nonce.
// The caller must independently establish the exact native view and
// predecessor; this function neither establishes nor consumes them.
func (c *holderRecordCodec) writerDigest(view HolderDecisionView, body []byte, prior uint64) (digest, nonce []byte, err error) {
	key, err := HolderDecisionKey(view.Class, view.Token, view.Holder)
	if err != nil || !bytes.Equal(key, view.Key) || len(view.CEBHash) != 32 || len(view.DependencyHash) != 32 ||
		prior == ^uint64(0) || view.Version != prior+1 || (prior == 0 && len(view.Predecessor) != 0) ||
		(prior > 0 && len(view.Predecessor) != 32) {
		return nil, nil, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	d, err := c.decision(view.Class, body)
	if err != nil || d.version != view.Version || d.identity.cebEpoch != view.CEBEpoch ||
		!bytes.Equal(d.identity.token, view.Token) || !bytes.Equal(d.identity.holder, view.Holder) {
		return nil, nil, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	nonce = binary.BigEndian.AppendUint64(nil, prior)
	raw, err := c.frame(key, binary.BigEndian.AppendUint64(nil, view.CEBEpoch), view.CEBHash, view.DependencyHash, nonce, view.Predecessor, body)
	if err != nil {
		return nil, nil, err
	}
	return c.native.hasher.Compute(string(raw)), nonce, nil
}

// writerRequest selects the one purpose of the decision class for the
// existing scoped-authority certificate grammar. Network, programme scope,
// owner and shard must come from the independently admitted native reader.
// Constructing this request is not authority, nonce consumption or proof.
func (c *holderRecordCodec) writerRequest(view HolderDecisionView, body []byte, prior uint64,
	network, programmeScope, owner []byte, shard uint32) (scopedAuthorityRequest, error) {
	if len(network) != 32 || len(programmeScope) == 0 || len(owner) == 0 || shard == core.MetachainShardId {
		return scopedAuthorityRequest{}, ErrHolderDecisionAdmission
	}
	digest, nonce, err := c.writerDigest(view, body, prior)
	if err != nil {
		return scopedAuthorityRequest{}, err
	}
	role := scopedCDA
	if view.Class == HolderFinancialCrimeDecision {
		role = scopedFCA
	}
	return scopedAuthorityRequest{
		use: scopedDecisionWriter, phase: scopedDirect, purpose: role, locus: shard, targetShard: shard,
		domain: bytes.Clone(network), scope: bytes.Clone(programmeScope), subject: bytes.Clone(view.Key),
		action: bytes.Clone(digest), owner: bytes.Clone(owner), digest: digest, nonce: nonce,
	}, nil
}
