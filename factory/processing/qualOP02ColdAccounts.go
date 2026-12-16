//go:build drwa_op02_qualification

package processing

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/disabled"
	"github.com/multiversx/mx-chain-go/common/holders"
	statDisabled "github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	stateFactory "github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/trie"
)

// op02ColdAccounts opens the exact selected execution-parent root of a
// stopped-copy state trie. It uses the upstream trie and AccountsDB readers;
// the supplied storer's read-only LevelDB option owns disk immutability.
func op02ColdAccounts(unit storage.Storer, root []byte, mar marshal.Marshalizer,
	hash hashing.Hasher, flags common.EnableEpochsHandler, converter core.PubkeyConverter,
	config *config.Config) (*state.AccountsDB, func() error, error) {
	if check.IfNil(unit) || check.IfNil(mar) || check.IfNil(hash) || len(root) != hash.Size() ||
		check.IfNil(flags) || check.IfNil(converter) || config == nil ||
		config.StateTriesConfig.MaxStateTrieLevelInMemory == 0 {
		return nil, nil, errOP02ColdCopy
	}
	manager, err := trie.NewTrieStorageManager(trie.NewTrieStorageManagerArgs{
		MainStorer: unit, Marshalizer: mar, Hasher: hash,
		GeneralConfig:  config.TrieStorageManagerConfig,
		IdleProvider:   disabled.NewProcessStatusHandler(),
		Identifier:     "OP02/read-only-user-accounts",
		StatsCollector: statDisabled.NewStateStatistics(),
	})
	if err != nil {
		return nil, nil, err
	}
	closeManager := func() error { return manager.Close() }
	main, err := trie.NewTrie(manager, mar, hash, flags, config.StateTriesConfig.MaxStateTrieLevelInMemory)
	if err != nil {
		return nil, nil, errors.Join(err, closeManager())
	}
	collector := stateDisabled.NewDisabledStateAccessesCollector()
	creator, err := stateFactory.NewAccountCreator(stateFactory.ArgsAccountCreator{
		Hasher: hash, Marshaller: mar, EnableEpochsHandler: flags, StateAccessesCollector: collector,
	})
	if err != nil {
		return nil, nil, errors.Join(err, closeManager())
	}
	accounts, err := state.NewAccountsDB(state.ArgsAccountsDB{
		Trie: main, Hasher: hash, Marshaller: mar, AccountFactory: creator,
		StoragePruningManager:  pruningDisabled.NewDisabledStoragePruningManager(),
		AddressConverter:       converter,
		SnapshotsManager:       stateDisabled.NewDisabledSnapshotsManager(),
		StateAccessesCollector: collector,
	})
	if err != nil {
		return nil, nil, errors.Join(err, closeManager())
	}
	closeAll := func() error { return errors.Join(accounts.Close(), closeManager()) }
	if err = accounts.RecreateTrie(holders.NewDefaultRootHashesHolder(root)); err != nil {
		return nil, nil, errors.Join(err, closeAll())
	}
	actual, err := accounts.RootHash()
	if err != nil || !bytes.Equal(actual, root) || accounts.JournalLen() != 0 ||
		accounts.EnforceDRWANetworkPlaneHead() != nil || accounts.VerifyDRWANetworkPlaneHeadProtection() != nil {
		return nil, nil, errors.Join(errOP02ColdCopy, closeAll())
	}
	return accounts, closeAll, nil
}
