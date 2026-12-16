package state

import (
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/errors"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
)

// ProtectedChildStartup is the bounded pre-account-adapter composition of the
// existing native owners. It is not a source of policy, resource selections or
// checkpoint evidence. A nil input leaves ordinary startup unchanged.
type ProtectedChildStartup struct {
	// The existing SP2-49 native decoder constructor and admitted codec bounds.
	RecordBytes, AmountBytes int

	// The SP2-22 retention and SP2-49 membership owners are composed using
	// the selected native storage service and the actual user main trie.
	// The supplied implementation must authenticate the complete retained
	// root/epoch set and complete owner inventory; it does not open arbitrary
	// history. It must not reconstruct a second retention owner on processing.
	OpenCheckpoints func(dataRetriever.StorageService, common.Trie) (*state.ProtectedChildCheckpoints, error)
	// NativeInventory binds the complete SP2-49 system-account scanner to the
	// SP2-22 Retained callback. The owner still supplies the authenticated
	// checkpoint set and its irreversible last-use lifecycle.
	NativeInventory bool

	// All three are separately measured reviewed resource selections. Zero
	// is unset. In particular none is derived from RecordBytes or AmountBytes.
	MaxLocators, MaxCheckpoints int
	MaxBytes                    uint64
}

func (s *ProtectedChildStartup) validate() error {
	if s == nil {
		return nil
	}
	if s.OpenCheckpoints == nil || s.RecordBytes <= 0 || s.AmountBytes <= 0 ||
		s.MaxLocators <= 0 || s.MaxCheckpoints <= 0 || s.MaxBytes == 0 {
		return fmt.Errorf("%w: incomplete protected child startup", errors.ErrAccountsAdapterCreation)
	}
	return nil
}

// composeProtectedChildStartup is invoked once per state creation cycle after
// the native trie exists, but before creating either account adapter. The
// checkpoint owner opens against the original data service, not a late ACK
// owner. ReadNode is bound by the state factory to the native trie decoder.
func (scf *stateComponentsFactory) composeProtectedChildStartup(main common.Trie) (state.ProtectedChildRoot, *state.ProtectedChildCheckpoints, error) {
	s := scf.protectedChildStartup
	if s == nil {
		return scf.protectedChildRoot, scf.protectedCheckpoints, nil
	}
	if check.IfNil(main) {
		return nil, nil, fmt.Errorf("%w: missing protected child main trie", errors.ErrAccountsAdapterCreation)
	}
	root, err := drwa.NewSupplyPositionRootDecoder(scf.core.InternalMarshalizer(), scf.core.Hasher(), s.RecordBytes, s.AmountBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errors.ErrAccountsAdapterCreation, err)
	}
	owned, err := s.OpenCheckpoints(scf.storageService, main)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errors.ErrAccountsAdapterCreation, err)
	}
	if owned == nil {
		return nil, nil, fmt.Errorf("%w: missing protected child checkpoint owner", errors.ErrAccountsAdapterCreation)
	}
	checkpoints := *owned
	if checkpoints.Retained == nil || (checkpoints.Locate == nil && !s.NativeInventory) ||
		checkpoints.MaxLocators != s.MaxLocators || checkpoints.MaxCheckpoints != s.MaxCheckpoints || checkpoints.MaxBytes != s.MaxBytes {
		return nil, nil, fmt.Errorf("%w: incomplete or mismatched protected child checkpoint owner", errors.ErrAccountsAdapterCreation)
	}
	if s.NativeInventory {
		checkpoints.Locate, err = drwa.NewNativeSupplyPositionLocator(main, scf.core.InternalMarshalizer(), scf.core.Hasher(),
			scf.core.EnableEpochsHandler(), checkpoints.Retained, s.RecordBytes, s.AmountBytes, s.MaxLocators, s.MaxCheckpoints, s.MaxBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", errors.ErrAccountsAdapterCreation, err)
		}
	}
	return root, &checkpoints, nil
}
