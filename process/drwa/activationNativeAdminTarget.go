package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
)

// verifyNativeFTAdminTarget derives the proposed post-SETUP admin commitment
// using the original registered token's actual immutable fields, not an
// owner-selected arbitrary hash. It runs only after the original activation
// authority checks; no role is granted and no SETUP/readiness receipt follows
// from this check. At seal the actual role assignments are independently
// compared again by SetupAdminState.
func verifyNativeFTAdminTarget(codec *registrationRecords, manager []byte, reader TokenAdminRecordReader, body *cebBody, shards uint32) error {
	// The private caller's AdmissionFor already read the committed manager
	// and matched the immutable registration association in this same
	// original read-only operation; do not repeat that native store read.
	if body == nil || !bytes.Equal(manager, ReservedManagerAddress()) {
		return ErrSetupAdminState
	}
	data, err := readNativeTokenAdminData(reader, body.token)
	if err != nil {
		return err
	}
	record := data.record
	if !bytes.Equal(record.Owner, manager) || string(record.TokenType) != core.FungibleESDT ||
		!setupManagerPropertiesMatch(record, core.FungibleESDT) || len(record.Roles) != 0 {
		return ErrSetupAdminState
	}
	bindings, err := codec.decodeRoleBindings(body.tokenAdminRoleBindings)
	if err != nil {
		return err
	}
	// For the first classified FT genesis the two local supply primitives
	// belong exclusively to the one selected native origin. Other secure
	// role bindings retain the existing independent pre-seal checks.
	mint, burn := false, false
	for _, binding := range bindings {
		for _, holder := range binding.holders {
			_, supply := tokenAdminSupplyRoles[string(binding.role)]
			if core.IsSmartContractAddress(holder) || supply && !bytes.Equal(holder, body.supplyOrigin) {
				return ErrSetupAdminState
			}
			mint = mint || string(binding.role) == core.ESDTRoleLocalMint
			burn = burn || string(binding.role) == core.ESDTRoleLocalBurn
		}
	}
	if !mint || !burn {
		return ErrSetupAdminState
	}
	expected, err := codec.tokenAdminStateHash(data.token, body.epoch, record, body.tokenAdminRoleBindings, shards)
	if err != nil || !bytes.Equal(expected, body.expectedTokenAdminStateHash) {
		return ErrSetupAdminState
	}
	return nil
}
