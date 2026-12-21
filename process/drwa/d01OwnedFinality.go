package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// D01-EC-01 option A selects initial enrollment at the metachain and
// currentization at the actual execution shard. The selected classes use
// the existing logical keys, never a new physical namespace.
const (
	d01HolderEnrollmentClass     = d01EnrollmentPrefix
	d01HolderCurrentizationClass = d01CurrentPrefix
	// Mapping selection supplies neither an authenticated assessment and
	// canonical transition nor the approved finalization/replica tariff.
	// No D01 native class or ingress is published until those are installed.
	d01NativeFinalityConfigured = false
)

// stageRecordOwned is the native importer's journal join for a class whose
// original operation already holds the rollback lifetime. It does not supply
// a class, a charge, an origin, or an activation decision. In particular, it
// uses prepareStage and Initialize exactly as Stage does; the original owner
// alone handles rollback and releases outputs.
func (f *FinalityImport) stageRecordOwned(op *rollbackOperation, key []byte, version uint64,
	predecessor, body, expectedOrigin []byte, charge func(uint64) error) (*vmcommon.VMOutput, error) {
	if f == nil || op == nil || op.owner == nil {
		return nil, errInvalidMetaContext
	}
	f.mut.Lock()
	defer f.mut.Unlock()
	var out *vmcommon.VMOutput
	err := op.withWrite(op.owner, f.args.Accounts, func() error {
		if f.records == nil || charge == nil || f.charge != nil {
			return ErrFinalityImport
		}
		origin, _, _, err := f.executingBlock()
		if err != nil {
			return err
		}
		if !bytes.Equal(origin, expectedOrigin) {
			return ErrFinalityImport
		}
		if f.args.Activation != nil {
			if err = verifyReadOnlyNativeState(op.owner.stores, func() error {
				return f.args.Activation(f.header.GetEpoch(), f.header.GetRound())
			}, ErrFinalityImport); err != nil {
				return err
			}
		}
		stage, err := f.records.prepareStage(pendingFinalCandidate{
			key: key, version: version, predecessor: predecessor, body: body, origin: origin,
		})
		if err != nil {
			return err
		}
		f.charge = charge
		defer func() { f.charge = nil }()
		out, err = stage()
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// stageEnrollment and stageCurrentization are the HELD original-writer
// adapters. They reuse the original D01 verification and the sole native
// finality importer; they neither appoint a source nor register a class.
func (p *d01EnrollmentProducer) stageEnrollment(op *rollbackOperation, context *HeaderTimeContext,
	importer *FinalityImport, charge func(uint64) error,
	cdaRaw, fcaRaw, assessment, cdaProof, fcaProof []byte) (*vmcommon.VMOutput, error) {
	return p.stageD01Record(op, context, importer, charge, func() ([]byte, []byte, error) {
		return p.verifiedEnrollmentRecord(context, cdaRaw, fcaRaw, assessment, cdaProof, fcaProof)
	})
}

func (p *d01EnrollmentProducer) stageCurrentization(op *rollbackOperation, context *HeaderTimeContext,
	importer *FinalityImport, charge func(uint64) error,
	binding holderCurrentEnrollmentBinding, evidence []byte) (*vmcommon.VMOutput, error) {
	return p.stageD01Record(op, context, importer, charge, func() ([]byte, []byte, error) {
		_, shard := context.HeaderIdentity()
		if shard != binding.control.Shard || len(evidence) == 0 {
			return nil, nil, errD01Enrollment
		}
		return p.verifiedCurrentizationRecord(context, binding, evidence)
	})
}

// stageD01Record refuses the unfunded/uninstalled native class under the
// original owner. Selection of the mapping does not install a source.
func (p *d01EnrollmentProducer) stageD01Record(op *rollbackOperation, context *HeaderTimeContext,
	importer *FinalityImport, charge func(uint64) error,
	prepare func() ([]byte, []byte, error)) (*vmcommon.VMOutput, error) {
	if p == nil || p.gate == nil || p.gate.codec == nil || p.boundary == nil {
		return nil, errD01Enrollment
	}
	if !d01NativeFinalityConfigured {
		return nil, op.withWrite(p.boundary, p.gate.codec.state.accounts, func() error { return errD01Enrollment })
	}
	return p.stageVerifiedD01Record(op, context, importer, charge, d01NewInitialRecord, prepare)
}

// Original business enrollment/currentization and an exact retry of an
// already registered pending candidate are distinct native owner contexts.
// There is no new external operation or caller-selected retry authority.
type d01StageMode uint8

const (
	d01NewInitialRecord d01StageMode = iota
	d01ExactPendingRetry
)

// stageVerifiedD01Record is the physical adapter, not the class selection.
// Both validated immutable records use the existing pending/final encoding;
// finalization is paid via the existing registered class. The permanent
// reservation counts the actual final key and complete envelope, once.
func (p *d01EnrollmentProducer) stageVerifiedD01Record(op *rollbackOperation, context *HeaderTimeContext,
	importer *FinalityImport, charge func(uint64) error, mode d01StageMode,
	prepare func() ([]byte, []byte, error)) (*vmcommon.VMOutput, error) {
	var key, body, origin []byte
	var release func()
	err := op.withWrite(p.boundary, p.gate.codec.state.accounts, func() error {
		c := p.gate.codec
		if importer == nil || charge == nil || prepare == nil || p.budget == nil ||
			importer.args.Accounts != c.state.accounts || importer.args.Hasher != c.hasher ||
			importer.args.Marshaller != c.marshaller || importer.args.MaxRecordBytes != c.maxBytes ||
			importer.args.Activation == nil || (mode != d01NewInitialRecord && mode != d01ExactPendingRetry) {
			return errD01Enrollment
		}
		epoch, err := p.context(context)
		if err != nil {
			return err
		}
		h, shard := context.HeaderIdentity()
		if shard != importer.args.SelfShardID || len(h) != c.hasher.Size() {
			return errD01Enrollment
		}
		key, body, err = prepare()
		if err != nil {
			return err
		}
		class := d01ClassForShard(shard)
		if len(key) != len(class)+c.hasher.Size() || !bytes.HasPrefix(key, []byte(class)) {
			return errD01Enrollment
		}
		origin = bytes.Clone(h)
		_, _, release, err = context.Lease()
		if err != nil {
			return err
		}
		r := &pendingFinalRecords{codec: c}
		// Existing H03 initial version zero, no successor of these immutable
		// scoped enrollment and token/epoch observations is installed here.
		candidate := pendingFinalCandidate{key: key, body: body, origin: origin}
		encoded, err := r.encode(candidate)
		if err != nil {
			return err
		}
		// Never treat a former detached direct record as an authenticated
		// final predecessor or create a second authoritative representation.
		direct, err := r.read(key)
		if err != nil || len(direct) != 0 {
			return keepNodeLocalFault(err, errD01Enrollment)
		}
		final, _, err := r.final(key)
		if err != nil || len(final) != 0 {
			return keepNodeLocalFault(err, errD01Enrollment)
		}
		pendingKey, err := r.key("pending", key)
		if err != nil {
			return err
		}
		pending, err := r.read(pendingKey)
		if err != nil {
			return keepNodeLocalFault(err, errD01Enrollment)
		}
		if mode == d01ExactPendingRetry {
			if !bytes.Equal(pending, encoded) {
				return errD01Enrollment
			}
			// The native owner rechecks the exact pending item and origin
			// workset in prepareStage; no repeated permanent reservation.
			return nil
		}
		if len(pending) != 0 {
			return errD01Enrollment
		}
		finalKey, err := r.key("final", key)
		if err != nil {
			return err
		}
		account, err := c.state.systemAccount()
		if err != nil {
			return err
		}
		return p.budget.reserve(account, epoch, uint64(len(finalKey))+uint64(len(encoded)))
	})
	if release != nil {
		defer release()
	}
	if err != nil {
		return nil, err
	}
	out, err := importer.stageRecordOwned(op, key, 0, nil, body, origin, charge)
	if err != nil {
		return nil, err
	}
	if (mode == d01ExactPendingRetry) != (out == nil) {
		return nil, op.withWrite(p.boundary, p.gate.codec.state.accounts, func() error { return errD01Enrollment })
	}
	return out, nil
}

// This maps only original staging, not an authenticated imported replica:
// shards may read the finalized enrollment dependency from the metachain.
func d01ClassForShard(shard uint32) string {
	if shard == core.MetachainShardId {
		return d01HolderEnrollmentClass
	}
	return d01HolderCurrentizationClass
}

func d01LogicalRecordKey(key []byte, hashSize int) bool {
	return len(key) == len(d01HolderEnrollmentClass)+hashSize && bytes.HasPrefix(key, []byte(d01HolderEnrollmentClass)) ||
		len(key) == len(d01HolderCurrentizationClass)+hashSize && bytes.HasPrefix(key, []byte(d01HolderCurrentizationClass))
}

// d01FinalBody preserves the existing authenticated D01 body bytes. The
// physical finality envelope is checked separately; pending bytes are never
// read as current material.
func (p *d01EnrollmentProducer) d01FinalBody(key, encoded []byte) ([]byte, error) {
	fields, err := p.d01FinalFields(key, encoded)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(fields[3]), nil
}

func (p *d01EnrollmentProducer) d01FinalFields(key, encoded []byte) ([][]byte, error) {
	c := p.gate.codec
	fields, err := c.unframe(encoded, 5)
	if err != nil || !d01LogicalRecordKey(key, c.hasher.Size()) ||
		!bytes.Equal(fields[0], key) || !bytes.Equal(fields[1], certificateNumber(0)) ||
		len(fields[2]) != 0 || len(fields[3]) == 0 || len(fields[4]) != c.hasher.Size() {
		return nil, errD01Enrollment
	}
	return fields, nil
}

func (p *d01EnrollmentProducer) readD01FinalRecord(key []byte) ([]byte, error) {
	r := &pendingFinalRecords{codec: p.gate.codec}
	encoded, _, err := r.final(key)
	if err != nil {
		return nil, err
	}
	return p.d01FinalBody(key, encoded)
}

// Detached historical component readers remain unchanged while no native D01
// producer is installed. A selected physical class has no direct-key fallback.
func (p *d01EnrollmentProducer) readD01Record(key []byte) ([]byte, error) {
	if d01NativeFinalityConfigured {
		return p.readD01FinalRecord(key)
	}
	_, raw, err := p.gate.replica(key)
	return raw, err
}
