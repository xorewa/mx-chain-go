package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// VerifyRegistrationMaterialization reads the registration's native materialization
// evidence from the metachain owner. It requires the exact expected family in
// both the native ESDT record and the retained E10 readiness record, the
// genesis-committed reserved manager and immutable manager-property profile,
// and completion of the family-specific false burn-for-all state on every
// configured shard through the readiness owner's ACK/funding predicate.
//
// The native caller must invoke it in one stable owner-held execution context.
// This is registration-readiness evidence, not current CEB role-grant authority,
// a new finality witness, or proof of subsequent shard changes. A typeless
// registration from before DynamicESDT activation cannot establish later typed
// readiness through the old ACKs; that requires the separately bound type
// materialization effect. Nothing is written.
func (r *BurnForAllReadiness) VerifyRegistrationMaterialization(tokenID, expectedFamily []byte) error {
	if err := r.verifyRegistrationMaterializationData(tokenID, expectedFamily); err != nil {
		return err
	}
	return r.Verify(tokenID)
}

// verifyRegistrationMaterializationData checks the original registration's
// current native type, manager and profile data. The caller must also run
// the independent E10 Verify in the same owning operation; this data alone
// is not a readiness or acknowledgement predicate.
func (r *BurnForAllReadiness) verifyRegistrationMaterializationData(tokenID, expectedFamily []byte) error {
	if r == nil || r.codec == nil || !vmcommon.ValidateToken(tokenID) {
		return ErrInvalidTypeMaterialization
	}
	if _, supported := burnReadinessTypeByte[string(expectedFamily)]; !supported {
		return ErrInvalidTypeMaterialization
	}
	readiness, err := r.load(tokenID)
	if err != nil {
		return errors.Join(ErrInvalidTypeMaterialization, err)
	}
	if readiness == nil {
		return ErrBurnForAllNotReady
	}
	if !bytes.Equal(readiness.family, expectedFamily) {
		return ErrInvalidTypeMaterialization
	}
	if r.args.Flags.IsFlagEnabled(common.DynamicESDTFlag) != (len(readiness.typeEffect) != 0) {
		return ErrBurnForAllNotReady
	}
	reader, ok := r.args.Roles.(TokenAdminRecordReader)
	if !ok || check.IfNil(reader) {
		return ErrInvalidTypeMaterialization
	}
	manager, err := CommittedReservedManager(r.args.Accounts)
	if err != nil {
		return errors.Join(ErrInvalidTypeMaterialization, err)
	}
	record, err := reader.TokenAdminRecord(bytes.Clone(tokenID))
	if err != nil {
		return errors.Join(ErrInvalidTypeMaterialization, err)
	}
	// The initial metachain record must still be the role-free, un-stopped
	// record established by registration (Part A 2241). Role assignment
	// follows activation in SETUP; this is not an all-shard supply proof.
	if !bytes.Equal(record.Owner, manager) || !bytes.Equal(record.TokenType, expectedFamily) ||
		!setupManagerPropertiesMatch(record, string(expectedFamily)) || len(record.Roles) != 0 || record.NFTCreateStopped {
		return ErrInvalidTypeMaterialization
	}
	return nil
}
