package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
)

// Owner200/201 P12 T08/T09 exact experimental representation. These are
// codec values only: neither convergenceFamilies nor the GAS class registry
// installs these families. No method below writes, allocates a nonce, admits
// a certificate, selects a release or proves currentness.
const (
	networkPlaneFamily   = "PLANE_STATE"
	networkPlanePhase    = "DRWAStateAck"
	networkPlaneClass    = "NETWORK_PLANE_STATE"
	networkReleaseFamily = "RELEASE_READINESS"
	networkReleasePhase  = "DRWAReleaseReadyAck"
	networkReleaseClass  = "NETWORK_RELEASE_READINESS"
	networkPlaneHeadKey  = common.DRWANetworkPlaneHeadKey
)

type networkPlaneCodec struct {
	codec                             *registrationRecords
	domain, subject, set, requiredSet []byte
	shards                            uint32
}

// The bound and configured execution count belong to the existing native
// owner. No new default capacity or metachain bitmap position is introduced.
func newNetworkPlaneCodec(codec *registrationRecords, domain []byte, shards uint32) (*networkPlaneCodec, error) {
	if codec == nil || check.IfNil(codec.marshaller) || check.IfNil(codec.hasher) || codec.hasher.Size() != 32 ||
		len(domain) != 32 || shards == 0 || uint64(shards) > uint64(codec.maxBytes/6) || codec.maxBytes <= 0 {
		return nil, errConvergence
	}
	subject, err := codec.frameBatch(true, []byte{byte(governedSubjectNetwork)}, domain)
	if err != nil {
		return nil, err
	}
	ids := make([][]byte, shards)
	for i := range ids {
		ids[i] = binary.BigEndian.AppendUint32(nil, uint32(i))
	}
	set, err := codec.frameBatch(true, ids...)
	if err != nil {
		return nil, err
	}
	return &networkPlaneCodec{codec: codec, domain: bytes.Clone(domain), subject: subject, set: set,
		requiredSet: codec.hasher.Compute(string(set)), shards: shards}, nil
}

type networkPlaneAction struct {
	family, phase, class                    string
	id, digest, prior, target, dependencies []byte
	mode                                    string
	release                                 []byte
}

func (c *networkPlaneCodec) hashFrame(fields ...[]byte) ([]byte, error) {
	body, err := c.codec.frameBatch(true, fields...)
	if err != nil {
		return nil, err
	}
	return c.codec.hasher.Compute(string(body)), nil
}

func (c *networkPlaneCodec) payload(class string, raw []byte) (networkPlaneAction, error) {
	var a networkPlaneAction
	a.class = class
	switch class {
	case networkPlaneClass:
		f, err := c.codec.unframeBatch(true, raw, 4)
		if err != nil || len(f[1]) != 32 || len(f[2]) != 32 {
			return a, errConvergence
		}
		a.family, a.phase, a.mode, a.release, a.prior = networkPlaneFamily, networkPlanePhase, string(f[0]), f[1], f[2]
		if a.mode == "FAIL_SAFE" && len(f[3]) != 0 || a.mode == "NORMAL" && len(f[3]) != 32 || a.mode != "FAIL_SAFE" && a.mode != "NORMAL" {
			return a, errConvergence
		}
		if a.target, err = c.hashFrame(f[0], f[1]); err != nil {
			return a, err
		}
		a.dependencies, err = c.hashFrame(f[2], f[3])
		return a, err
	case networkReleaseClass:
		f, err := c.codec.unframeBatch(true, raw, 2)
		if err != nil || len(f[0]) != 32 || len(f[1]) != 32 {
			return a, errConvergence
		}
		a.family, a.phase, a.target, a.prior = networkReleaseFamily, networkReleasePhase, f[0], f[1]
		a.dependencies, err = c.hashFrame(f[1], f[0])
		return a, err
	default:
		return a, errConvergence
	}
}

// action decodes the exact native GAS envelope, independently deriving the
// immutable payload/action commitments using the existing GAS identity.
// Successful decoding is data, not an admitted GAS action.
func (c *networkPlaneCodec) action(raw []byte) (networkPlaneAction, error) {
	var none networkPlaneAction
	f, err := c.codec.unframeBatch(true, raw, 10)
	if err != nil || !bytes.Equal(f[0], c.domain) || !bytes.Equal(f[1], c.subject) || len(f[3]) != 0 ||
		len(f[4]) != 8 || len(f[5]) != 8 || len(f[6]) != 8 || len(f[7]) != 8 {
		return none, errConvergence
	}
	a, err := c.payload(string(f[2]), f[8])
	if err != nil {
		return none, err
	}
	bindings, err := c.codec.frameBatch(true, a.prior, a.dependencies)
	if err != nil || !bytes.Equal(bindings, f[9]) {
		return none, errConvergence
	}
	p := governedActionProposal{subject: f[1], class: f[2], nonce: binary.BigEndian.Uint64(f[4])}
	g := governedActionRecords{codec: c.codec, domain: c.domain}
	a.digest, a.id = g.identity(raw, p)
	if len(a.id) != 32 || bytes.Equal(a.id, make([]byte, 32)) || len(a.digest) != 32 {
		return none, errConvergence
	}
	return a, nil
}

// networkPlaneBinding is separate from the unchanged token convergence
// binding. Network subject appears both as subject and as lineage, and the
// version field is explicitly empty. No token ID or fake uint64 is admitted.
type networkPlaneBinding struct {
	family, phase                                    string
	action, digest, target, dependencies, prior, raw []byte
}

func (c *networkPlaneCodec) binding(a networkPlaneAction) ([]byte, error) {
	encoded, err := c.codec.frameBatch(true, []byte(a.family), a.id, a.digest, []byte(a.phase), c.subject, nil,
		a.target, a.dependencies, c.requiredSet, c.set, c.subject, a.prior)
	if err != nil {
		return nil, err
	}
	if _, err = c.decodeBinding(encoded); err != nil {
		return nil, err
	}
	return encoded, nil
}

func (c *networkPlaneCodec) decodeBinding(raw []byte) (networkPlaneBinding, error) {
	var none networkPlaneBinding
	f, err := c.codec.unframeBatch(true, raw, 12)
	if err != nil || !bytes.Equal(f[4], c.subject) || !bytes.Equal(f[10], c.subject) || len(f[5]) != 0 ||
		!bytes.Equal(f[8], c.requiredSet) || !bytes.Equal(f[9], c.set) || len(f[1]) != 32 || bytes.Equal(f[1], make([]byte, 32)) ||
		len(f[2]) != 32 || len(f[6]) != 32 || len(f[7]) != 32 || len(f[11]) != 32 {
		return none, errConvergence
	}
	family, phase := string(f[0]), string(f[3])
	if (family != networkPlaneFamily || phase != networkPlanePhase) && (family != networkReleaseFamily || phase != networkReleasePhase) {
		return none, errConvergence
	}
	return networkPlaneBinding{family: family, phase: phase, action: f[1], digest: f[2], target: f[6], dependencies: f[7], prior: f[11], raw: bytes.Clone(raw)}, nil
}

// verifyBinding establishes the exact byte relation to the decoded GAS data.
// The actual native GAS/finality owner must still prove admission/effectivity.
func (c *networkPlaneCodec) verifyBinding(envelope, raw []byte) (networkPlaneAction, networkPlaneBinding, error) {
	var none networkPlaneBinding
	a, err := c.action(envelope)
	if err != nil {
		return a, none, err
	}
	expected, err := c.binding(a)
	if err != nil || !bytes.Equal(expected, raw) {
		return a, none, errConvergence
	}
	b, err := c.decodeBinding(raw)
	return a, b, err
}

func (c *networkPlaneCodec) phaseKeys(raw []byte) (progress, receipt, parent []byte, err error) {
	b, err := c.decodeBinding(raw)
	if err != nil {
		return nil, nil, nil, err
	}
	identity, err := c.codec.frameBatch(true, []byte(b.family), b.action, []byte(b.phase), c.subject)
	if err != nil {
		return nil, nil, nil, err
	}
	digest := c.codec.hasher.Compute(string(identity))
	return append([]byte(convergencePrefix), identity...), append([]byte(convergenceReceiptPrefix), digest...), append([]byte(convergenceParentPrefix), digest...), nil
}

func (c *networkPlaneCodec) pending(raw []byte) ([]byte, error) {
	return c.progress(raw, &convergenceProgress{status: "PENDING", bitmap: make([]byte, common.GetBitmapSize(int(c.shards))), acks: make([][]byte, c.shards)})
}

func (c *networkPlaneCodec) progress(raw []byte, p *convergenceProgress) ([]byte, error) {
	if _, err := c.decodeBinding(raw); err != nil {
		return nil, err
	}
	if p == nil || len(p.acks) != int(c.shards) || len(p.bitmap) != common.GetBitmapSize(int(c.shards)) {
		return nil, errConvergence
	}
	// Reuse the exact generic convergence encoding and validation. No state
	// or host is present on this data-only record helper.
	r := convergenceRecords{codec: c.codec}
	copyProgress := &convergenceProgress{status: p.status, bitmap: bytes.Clone(p.bitmap), acks: p.acks}
	value, err := r.value(raw, copyProgress)
	if err != nil {
		return nil, err
	}
	if _, err = c.decodeProgress(raw, value); err != nil {
		return nil, err
	}
	return value, nil
}

func (c *networkPlaneCodec) decodeProgress(raw, value []byte) (*convergenceProgress, error) {
	if _, err := c.decodeBinding(raw); err != nil {
		return nil, err
	}
	fields, err := c.codec.unframeBatch(true, value, 5)
	if err != nil {
		return nil, err
	}
	if _, err = c.codec.unframeBatch(true, fields[3], int(c.shards)); err != nil {
		return nil, err
	}
	r := convergenceRecords{codec: c.codec}
	return r.decodeProgress(value, raw, int(c.shards))
}

func (c *networkPlaneCodec) ack(raw []byte, shard uint32, localExecution []byte) (key, value, carrier []byte, err error) {
	if _, err = c.decodeBinding(raw); err != nil {
		return nil, nil, nil, err
	}
	if shard >= c.shards || len(localExecution) != 32 {
		return nil, nil, nil, errConvergence
	}
	key, value, err = convergenceAckItem(c.codec, raw, shard)
	if err != nil {
		return nil, nil, nil, err
	}
	carrier, err = c.codec.frameBatch(true, raw, binary.BigEndian.AppendUint32(nil, shard), localExecution)
	return key, value, carrier, err
}

// releaseParent is the separately typed metachain readiness receipt plus
// complete execution-only progress; it does not resolve or approve release Q.
func (c *networkPlaneCodec) releaseParent(raw, complete, metaReceipt []byte) ([]byte, error) {
	b, err := c.decodeBinding(raw)
	if err != nil || b.family != networkReleaseFamily || len(metaReceipt) != 32 {
		return nil, errConvergence
	}
	p, err := c.decodeProgress(raw, complete)
	if err != nil || p.status != "COMPLETE" {
		return nil, errConvergence
	}
	return c.hashFrame(raw, p.commitment, metaReceipt)
}

// runtimeHead encodes only an exact Plane-State transition, not release
// readiness. It is a prospective DATA item; no owner writes it in this row.
func (c *networkPlaneCodec) runtimeHead(envelope, raw []byte) (key, value, commitment []byte, err error) {
	a, _, err := c.verifyBinding(envelope, raw)
	if err != nil || a.family != networkPlaneFamily {
		return nil, nil, nil, errConvergence
	}
	value, err = c.codec.frameBatch(true, []byte(a.mode), a.id, a.release, c.codec.hasher.Compute(string(raw)), a.prior)
	if err != nil {
		return nil, nil, nil, err
	}
	return []byte(networkPlaneHeadKey), value, c.codec.hasher.Compute(string(value)), nil
}

func (c *networkPlaneCodec) verifyRuntimeHead(envelope, raw, value []byte) error {
	_, expected, _, err := c.runtimeHead(envelope, raw)
	if err != nil || !bytes.Equal(expected, value) {
		return errConvergence
	}
	return nil
}
