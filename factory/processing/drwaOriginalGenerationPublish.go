package processing

import (
	"bytes"
	"crypto/sha256"
	"errors"

	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

type drwaOutputCheckpoint func(string) error

type drwaOriginalOutputMember struct {
	name  string
	value []byte
}

// The local digest is used only inside this write/readback operation. The
// capture provides no digest to a recovery caller or to the custodian.
func (o *drwaIdentityLifecycle) publishOriginalGeneration(identity *drwa.DeploymentIdentity,
	expected drwaOriginalGenerationExpectation, raw []byte, marshaller marshal.Marshalizer,
	hasher hashing.Hasher, checkpoint func(string) error) error {
	o.mutex.Lock()
	defer o.mutex.Unlock()

	u := o.unit
	if u == nil || u.closed || o.failure != nil || identity == nil || u.identity != identity ||
		u.db == nil || u.originalOutput == nil {
		return drwa.ErrDeploymentIdentity
	}

	identityRaw := identity.Raw()
	commitment := startupCommitment(expected.originalConfig, identityRaw, expected.originalDatabasePath)
	if len(commitment) == 0 || !bytes.Equal(commitment, u.admittedStartupCommitment) {
		return errDRWAProvenanceMismatch
	}
	if len(raw) > drwaOriginalGenerationMaxBytes() ||
		len(identityRaw) > opt.DefaultWriteBuffer-len(drwa.DeploymentIdentityRecord)-8 {
		return errDRWAProvenanceOversize
	}
	if len(raw) == 0 || len(identityRaw) == 0 {
		return errDRWAProvenanceTorn
	}

	for _, member := range []drwaOriginalOutputMember{
		{drwa.DeploymentIdentityRecord, identityRaw}, {drwaStartupCommitmentKey, commitment},
	} {
		retained, err := u.db.Get([]byte(member.name))
		if err != nil || !bytes.Equal(retained, member.value) {
			return errors.Join(errDRWAProvenanceMismatch, err)
		}
	}
	// A predecessor's existing capture is a conflict, including an empty value.
	if _, err := u.db.Get([]byte(drwaOriginalGenerationProvenanceKey)); !errors.Is(err, storage.ErrKeyNotFound) {
		return errors.Join(drwa.ErrDeploymentIdentity, err)
	}

	expected.recordSHA256 = sha256.Sum256(raw)
	verify := func(files drwaProvenanceCaptureOpener) error {
		_, err := u.verifyOriginalGenerationLocked(files, expected, raw, marshaller, hasher)
		return err
	}
	err := u.originalOutput.publish(raw, verify, checkpoint)
	if err != nil {
		// As with a failed native journal write, do not re-use this owner
		// after a potentially durable or ambiguous filesystem operation.
		o.failure = errors.Join(drwa.ErrDeploymentIdentity, err)
		return o.failure
	}
	return nil
}
