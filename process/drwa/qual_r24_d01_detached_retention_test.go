package drwa

// Historical detached D01 component exercises retain their direct storage
// geometry and all original assertions. These writers are not part of native
// production compilation; the pending/final adapter is the proposed native path.

// storeUnique is performed only inside the original native journal. The
// existing permanent budget accounts for the exact retained bytes.
func (p *d01EnrollmentProducer) storeUnique(key, value []byte, epoch uint32) error {
	account, err := p.gate.codec.state.systemAccount()
	if err != nil {
		return err
	}
	old, _, err := account.RetrieveValue(key)
	if err != nil || len(old) != 0 {
		return errD01Enrollment
	}
	return p.budget.retain(account, epoch, scopedAdmissionWrite{key, value})
}

func (p *d01EnrollmentProducer) retainEnrollment(operation *rollbackOperation, context *HeaderTimeContext,
	cdaRaw, fcaRaw, assessment, cdaProof, fcaProof []byte) error {
	epoch, err := p.context(context)
	if err != nil {
		return err
	}
	return operation.withWrite(p.boundary, p.gate.codec.state.accounts, func() error {
		key, raw, err := p.verifiedEnrollmentRecord(context, cdaRaw, fcaRaw, assessment, cdaProof, fcaProof)
		if err != nil {
			return err
		}
		_, _, release, err := context.Lease()
		if err != nil {
			return err
		}
		defer release()
		return p.storeUnique(key, raw, epoch)
	})
}

func (p *d01EnrollmentProducer) retainCurrentization(operation *rollbackOperation, context *HeaderTimeContext,
	binding holderCurrentEnrollmentBinding, evidence []byte) error {
	epoch, err := p.context(context)
	if err != nil || len(evidence) == 0 {
		return errD01Enrollment
	}
	_, shard := context.HeaderIdentity()
	if shard != binding.control.Shard {
		return errD01Enrollment
	}
	return operation.withWrite(p.boundary, p.gate.codec.state.accounts, func() error {
		key, raw, err := p.verifiedCurrentizationRecord(context, binding, evidence)
		if err != nil {
			return err
		}
		_, _, release, err := context.Lease()
		if err != nil {
			return err
		}
		defer release()
		return p.storeUnique(key, raw, epoch)
	})
}
