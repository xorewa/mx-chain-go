package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	stateFactory "github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
)

// ArgsRetentionReadAccounts are the native codecs of the node's state.
type ArgsRetentionReadAccounts struct {
	Marshaller       marshal.Marshalizer
	Hasher           hashing.Hasher
	EnableEpochs     common.EnableEpochsHandler
	AddressConverter core.PubkeyConverter
}

// NewRetentionReadAccounts opens the accounts adapter that only the registry
// retention readers use (EXT-5). The retention owner reads the registry at a
// committed settled root from the block-commit path, while the Supernova
// headers executor mutates the node's live adapter on its own goroutine; a
// read-only guard on the live adapter would see those writes. This adapter
// is an upstream AccountsDB over the same trie storage (the pattern of the
// API/historical adapters: state/factory/accountsAdapterAPICreator.go
// CreateAccountsAdapterAPIOnHistorical with the disabled snapshot, pruning
// and accesses-collector arguments of factory/state/stateComponents.go), on
// its own main trie recreated through the live adapter's GetTrie. Nothing
// writes to it, so the readers' guard still proves that their own read left
// it unchanged. It is never closed: closing an AccountsDB closes its trie's
// storage manager, which the live adapter owns.
func NewRetentionReadAccounts(live state.AccountsAdapter, args ArgsRetentionReadAccounts) (state.AccountsAdapter, error) {
	if check.IfNil(live) || check.IfNil(args.Marshaller) || check.IfNil(args.Hasher) ||
		check.IfNil(args.EnableEpochs) || check.IfNil(args.AddressConverter) {
		return nil, ErrFinalityImport
	}
	root, err := live.RootHash()
	if err != nil {
		return nil, err
	}
	main, err := live.GetTrie(bytes.Clone(root))
	if err != nil {
		return nil, err
	}
	if check.IfNil(main) {
		return nil, ErrFinalityImport
	}
	collector := stateDisabled.NewDisabledStateAccessesCollector()
	creator, err := stateFactory.NewAccountCreator(stateFactory.ArgsAccountCreator{
		Hasher: args.Hasher, Marshaller: args.Marshaller, EnableEpochsHandler: args.EnableEpochs, StateAccessesCollector: collector,
	})
	if err != nil {
		return nil, err
	}
	accounts, err := state.NewAccountsDB(state.ArgsAccountsDB{
		Trie: main, Hasher: args.Hasher, Marshaller: args.Marshaller, AccountFactory: creator,
		StoragePruningManager:  pruningDisabled.NewDisabledStoragePruningManager(),
		AddressConverter:       args.AddressConverter,
		SnapshotsManager:       stateDisabled.NewDisabledSnapshotsManager(),
		StateAccessesCollector: collector,
	})
	if err != nil {
		return nil, err
	}
	opened, err := accounts.RootHash()
	if err != nil {
		return nil, keepNodeLocalFault(err, ErrFinalityImport)
	} else if !bytes.Equal(opened, root) || accounts.JournalLen() != 0 {
		return nil, ErrFinalityImport
	}
	return accounts, nil
}
