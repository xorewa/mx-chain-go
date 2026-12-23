package processing

import (
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/alteredAccount"
)

// SP2-59 genesis-epoch restart, revision 5: the two genesis indexer messages
// under owner entry 335 (option A). On a persisted DRWA genesis-epoch restart
// each message is sent in full when its original payload can be rebuilt in
// full, and otherwise suppressed and logged; a partial or empty payload is
// never sent. Only the indexer outport is affected: this replaces, on that
// path only, the upstream calls at processComponents.go:682 (SaveAccounts,
// :1432) and the SaveBlock of indexGenesisBlocks (:1651). The genesis storage
// writes of indexGenesisBlocks are read back instead (readGenesisIndexing).
// No production caller: O19 = A keeps the refusal in Create (:483) until the
// activation change (D9) is reviewed and the owner confirms it.

const (
	drwaGenesisSaveAccounts = "genesis SaveAccounts"
	drwaGenesisSaveBlock    = "genesis SaveBlock"

	// The SaveAccounts payload is every account of the genesis user trie
	// (indexAndReturnGenesisAccounts). It is complete only when D5a restored
	// the complete genesis state.
	drwaGenesisReasonStateIncomplete = "genesis account state incomplete after state pruning; the full genesis accounts cannot be rebuilt"
	// The SaveBlock payload includes the genesis smart contract result pool,
	// which only the genesis process produces (genesis/parsing/accountsParser.go
	// setScrsTxsPool) and the original start never persists (indexGenesisBlocks
	// stores miniblocks and transactions, the history repository result hashes
	// only). A persisted restart must not rerun genesis, so this payload can
	// never be rebuilt in full from the node's retained data.
	drwaGenesisReasonSCRPoolNotRetained = "genesis smart contract result pool is produced only by the genesis process and is not retained; the full genesis block cannot be rebuilt"
)

var errDRWAGenesisIndexerNotApplicable = errors.New("genesis indexer rule applies only to a persisted DRWA genesis-epoch restart")

// drwaGenesisIndexerSuppression is one genesis indexer message not sent.
type drwaGenesisIndexerSuppression struct {
	message string
	reason  string
	epoch   uint32
	shard   uint32
}

// indexGenesisEpochRestart applies entry 335 to the two genesis messages.
// genesisRestored is D5a's result (prepareDRWAGenesisEpochUserState). It
// returns the genesis accounts actually sent (empty when none) and the
// suppressions it logged. Ordinary nodes and original starts are refused:
// for them the upstream calls stay as they are.
func (pcf *processComponentsFactory) indexGenesisEpochRestart(genesisRestored bool) (
	map[string]*alteredAccount.AlteredAccount, []drwaGenesisIndexerSuppression, error) {
	startup := pcf.drwaInitialProgrammeStartup
	if startup == nil || !startup.Persisted || check.IfNil(pcf.statusComponents) || check.IfNil(pcf.bootstrapComponents) ||
		check.IfNil(pcf.bootstrapComponents.EpochBootstrapParams()) || check.IfNil(pcf.bootstrapComponents.ShardCoordinator()) ||
		pcf.bootstrapComponents.EpochBootstrapParams().Epoch() != pcf.config.EpochStartConfig.GenesisEpoch {
		return nil, nil, errDRWAGenesisIndexerNotApplicable
	}
	outportHandler := pcf.statusComponents.OutportHandler()
	if check.IfNil(outportHandler) || !outportHandler.HasDrivers() {
		// Upstream sends neither message without drivers; nothing is suppressed.
		return map[string]*alteredAccount.AlteredAccount{}, nil, nil
	}
	epoch := pcf.bootstrapComponents.EpochBootstrapParams().Epoch()
	shard := pcf.bootstrapComponents.ShardCoordinator().SelfId()

	var suppressed []drwaGenesisIndexerSuppression
	suppress := func(message, reason string) {
		// Same level and form as upstream's "cannot index genesis accounts"
		// (processComponents.go:684): a genesis indexer message not sent.
		log.Warn("DRWA genesis-epoch restart: genesis indexer message suppressed",
			"message", message, "reason", reason, "epoch", epoch, "shard", shard)
		suppressed = append(suppressed, drwaGenesisIndexerSuppression{message: message, reason: reason, epoch: epoch, shard: shard})
	}

	genesisAccounts := map[string]*alteredAccount.AlteredAccount{}
	if genesisRestored {
		accounts, err := pcf.indexAndReturnGenesisAccounts()
		if err != nil {
			// The upstream genesis account indexer warns and continues after a
			// failed message. The independent SaveBlock suppression still has to
			// be recorded on this path.
			log.Warn("cannot index genesis accounts", "error", err)
		} else {
			genesisAccounts = accounts
		}
	} else {
		suppress(drwaGenesisSaveAccounts, drwaGenesisReasonStateIncomplete)
	}
	suppress(drwaGenesisSaveBlock, drwaGenesisReasonSCRPoolNotRetained)
	return genesisAccounts, suppressed, nil
}
