package drwa

import (
	"bytes"
)

// dependencyRetention keeps, on the metachain, the materials of a token's CEB
// dependencies under the local dependency gate's own keys, so that the node
// can resolve the current CEB it asks the execution shards to resolve
// (DEFECTS item 32). The driver operation that sends a material to the shards
// stores it here first, in its own journal, charged to the chain-global
// retained-record budget (D07) exactly as the programme-authority
// installation charges its records.
type dependencyRetention struct {
	codec  *registrationRecords
	block  ConvergenceBlockSource
	limits RegistrationResourceLimits
	set    bool
}

// setLimits gives the retention, once, the node's retained-record limits.
func (r *dependencyRetention) setLimits(codec *registrationRecords, block ConvergenceBlockSource, limits RegistrationResourceLimits) bool {
	if r.set || codec == nil || block == nil || limits.Records == 0 || limits.RetainedBytes == 0 || limits.NewRecordsPerEpoch == 0 {
		return false
	}
	r.codec, r.block, r.limits, r.set = codec, block, limits, true
	return true
}

func (r *dependencyRetention) budget() *scopedAdmissionRecords {
	return &scopedAdmissionRecords{codec: r.codec, limits: scopedAdmissionLimits{recordBytes: r.codec.maxBytes,
		records: r.limits.Records, retainedBytes: r.limits.RetainedBytes, newRecordsPerEpoch: r.limits.NewRecordsPerEpoch}}
}

// admits decides, without writing, this retention's own refusals before the
// operation's first write: each material must hash to its reference (the
// node stores nothing it has not verified; the shard's gate applies the same
// rule in installDependency); an item already held with the same bytes is
// neither written nor charged, and other bytes under the same identity
// refuse the operation (Part A L5452: "Equal-version conflicting bytes or
// dependency hashes reject"; "An exact duplicate is idempotent only for that
// object's proved canonical state and phase"); and the node's budget must
// have room for the whole batch of new items. It decides nothing else: the
// write that follows, the funding owner and the store can still fail, and
// such a failure is an error of the driver call whose writes the native
// processor reverts. Without limits it stores nothing and returns none.
func (r *dependencyRetention) admits(references []LocalDependencyReference, materials [][]byte) ([]scopedAdmissionWrite, error) {
	return r.admitsWithReads(references, materials, nil)
}

func (r *dependencyRetention) admitsWithReads(references []LocalDependencyReference, materials [][]byte, view *activationPreflightReads) ([]scopedAdmissionWrite, error) {
	if !r.set {
		return nil, nil
	}
	if len(references) != len(materials) {
		return nil, errCurrentLocalDependency
	}
	account, err := r.codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	read, err := view.readFor(r.codec, account)
	if err != nil {
		return nil, err
	}
	var writes []scopedAdmissionWrite
	for i, reference := range references {
		material := materials[i]
		if len(reference.Kind) == 0 || len(reference.ID) == 0 || len(reference.Version) == 0 || len(material) == 0 ||
			len(material) > r.codec.maxBytes || !bytes.Equal(r.codec.hasher.Compute(string(material)), reference.Hash) {
			return nil, errCurrentLocalDependency
		}
		identity, frameErr := r.codec.frame(reference.Kind, reference.ID, reference.Version)
		if frameErr != nil {
			return nil, keepNodeLocalFault(frameErr, errCurrentLocalDependency)
		}
		key := append([]byte(currentLocalDependencyPrefix), identity...)
		for _, earlier := range writes {
			if bytes.Equal(earlier.key, key) {
				return nil, errCurrentLocalDependency
			}
		}
		old, readErr := read(key)
		if readErr != nil {
			return nil, readErr
		}
		if len(old) != 0 {
			if !bytes.Equal(old, material) {
				return nil, errCurrentLocalDependency
			}
			continue
		}
		writes = append(writes, scopedAdmissionWrite{key, bytes.Clone(material)})
	}
	if len(writes) == 0 {
		return nil, nil
	}
	_, _, epoch, err := r.block.ExecutingBlock()
	if err != nil {
		return nil, err
	}
	if err = view.unchanged(); err != nil {
		return nil, err
	}
	if err = r.budget().admitsRecordsRead(read, epoch, false, writes...); err != nil {
		return nil, err
	}
	return writes, nil
}

// retain writes what admits decided, with the budget, in the journal of the
// operation in execution.
func (r *dependencyRetention) retain(writes []scopedAdmissionWrite) error {
	if len(writes) == 0 {
		return nil
	}
	account, err := r.codec.state.systemAccount()
	if err != nil {
		return err
	}
	_, _, epoch, err := r.block.ExecutingBlock()
	if err != nil {
		return err
	}
	return r.budget().retain(account, epoch, writes...)
}
