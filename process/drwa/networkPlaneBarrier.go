package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// networkPlaneEvidence is an observation of one exact transition from the
// competent native control/retention owner, not a wire record. The owner must
// independently authenticate GAS admission, canonical selected state, local
// application and final ACK carriers against their original native roots.
// Submitted is a separately observed submission, not inferred from absence.
// A nil local observation means no established local application/ACK.
type networkPlaneEvidence struct {
	envelope, binding, metaHead, progress, metaReceipt []byte
	submitted, canonical                               bool
	local                                              []*networkPlaneLocalEvidence
}

type networkPlaneLocalEvidence struct {
	shard   uint32
	head    []byte
	carrier []byte
}

// networkPlaneObservationSource is a receiving seam for the native P12
// owner. It must establish the complete configured shard set and the same
// authoritative metachain transition instance for all reads. It must refuse
// unavailable history, not manufacture evidence from a data encoding. No
// production source is installed by this observation method.
type networkPlaneObservationSource interface {
	readVerifiedNetworkPlane() (networkPlaneEvidence, error)
}

// observeNetworkPlaneBarrier uses the existing reviewed native representation
// without inventing a new phase, identity, receipt or persistence operation.
// In particular, a canonical metachain transition is not global effectivity,
// a locally applied head is not final ACK credit, and release readiness is
// not a plane-state ACK. Each carrier has already been authenticated by the
// owner; the exact carrier hash must also match credited progress.
func (c *networkPlaneCodec) observeNetworkPlaneBarrier(source networkPlaneObservationSource) (networkPlaneObservation, error) {
	var none networkPlaneObservation
	if c == nil || check.IfNilReflect(source) {
		return none, errConvergence
	}
	e, err := source.readVerifiedNetworkPlane()
	if err != nil {
		return none, err
	}
	a, _, err := c.verifyBinding(e.envelope, e.binding)
	if err != nil || !e.submitted && !e.canonical {
		return none, errConvergence
	}
	out := networkPlaneObservation{
		family: a.family, mode: a.mode, action: bytes.Clone(a.id),
		release: bytes.Clone(a.release), prior: bytes.Clone(a.prior), dependencies: bytes.Clone(a.dependencies), submitted: e.submitted, canonical: e.canonical,
		applied: make([]bool, c.shards), acknowledged: make([]bool, c.shards),
	}
	if !e.canonical {
		if len(e.metaHead) != 0 || len(e.progress) != 0 || len(e.metaReceipt) != 0 || len(e.local) != 0 {
			return none, errConvergence
		}
		return out, nil
	}
	if len(e.local) != int(c.shards) {
		return none, errConvergence
	}
	p, err := c.decodeProgress(e.binding, e.progress)
	if err != nil {
		return none, err
	}
	if a.family == networkPlaneFamily {
		if len(e.metaReceipt) != 0 || c.verifyRuntimeHead(e.envelope, e.binding, e.metaHead) != nil {
			return none, errConvergence
		}
		out.headCommitment = c.codec.hasher.Compute(string(e.metaHead))
	} else {
		if len(e.metaHead) != 0 || len(e.metaReceipt) != 0 && len(e.metaReceipt) != 32 {
			return none, errConvergence
		}
		out.release = bytes.Clone(a.target)
	}
	for i, local := range e.local {
		applied, ack, err := c.observeNetworkPlaneLocal(a, e, p.acks[i], uint32(i), local)
		if err != nil {
			return none, err
		}
		out.applied[i], out.acknowledged[i] = applied, ack
	}
	out.allACK = p.status == "COMPLETE"
	if a.family == networkReleaseFamily {
		out.allACK = out.allACK && len(e.metaReceipt) == 32
		if out.allACK {
			out.releaseParent, err = c.releaseParent(e.binding, e.progress, e.metaReceipt)
			if err != nil {
				return none, err
			}
		}
	}
	return out, nil
}

func (c *networkPlaneCodec) observeNetworkPlaneLocal(a networkPlaneAction, e networkPlaneEvidence, credit []byte, shard uint32, local *networkPlaneLocalEvidence) (bool, bool, error) {
	if local == nil {
		if len(credit) != 0 {
			return false, false, errConvergence
		}
		return false, false, nil
	}
	if local.shard != shard {
		return false, false, errConvergence
	}
	if a.family == networkPlaneFamily {
		if c.verifyRuntimeHead(e.envelope, e.binding, local.head) != nil {
			return false, false, errConvergence
		}
	} else if len(local.head) != 0 {
		return false, false, errConvergence
	}
	if len(local.carrier) == 0 {
		if len(credit) != 0 || a.family == networkReleaseFamily {
			return false, false, errConvergence
		}
		return true, false, nil
	}
	fields, err := c.codec.unframeBatch(true, local.carrier, 3)
	if err != nil {
		return false, false, err
	}
	_, _, exact, err := c.ack(e.binding, shard, fields[2])
	if err != nil || !bytes.Equal(exact, local.carrier) {
		return false, false, errConvergence
	}
	if len(credit) == 0 {
		return true, false, nil // canonical local application, credit not yet imported
	}
	if !bytes.Equal(credit, c.codec.hasher.Compute(string(exact))) {
		return false, false, errConvergence
	}
	return true, true, nil
}

// observeNetworkPlaneExitLink checks the existing Owner201 prior and phase
// binding between three independently selected observations. It is purely a
// consistency diagnostic: the release owner's actual target-to-release
// mapping, NG approval, deployed build, native/profile repair and current
// root-fence evidence are still independent requirements. No writer or
// admission can consume this result as authorization.
func (c *networkPlaneCodec) observeNetworkPlaneExitLink(failSafeSource, readinessSource, normalSource networkPlaneObservationSource) error {
	failed, err := c.observeNetworkPlaneBarrier(failSafeSource)
	if err != nil || failed.family != networkPlaneFamily || failed.mode != "FAIL_SAFE" || !failed.canonical {
		return errConvergence
	}
	ready, err := c.observeNetworkPlaneBarrier(readinessSource)
	if err != nil || ready.family != networkReleaseFamily || !ready.canonical || !ready.allACK ||
		!bytes.Equal(ready.prior, failed.headCommitment) {
		return errConvergence
	}
	normal, err := c.observeNetworkPlaneBarrier(normalSource)
	if err != nil || normal.family != networkPlaneFamily || normal.mode != "NORMAL" ||
		!bytes.Equal(normal.prior, failed.headCommitment) {
		return errConvergence
	}
	deps, err := c.hashFrame(normal.prior, ready.releaseParent)
	if err != nil || !bytes.Equal(deps, normal.dependencies) {
		return errConvergence
	}
	return nil
}
