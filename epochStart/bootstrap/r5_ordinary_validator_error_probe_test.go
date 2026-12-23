package bootstrap

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	epochStartMocks "github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks/epochStart"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/syncer"
)

type y11MissingValidatorSyncer struct {
	syncer.TransactionsSyncHandlerMock
}

func (*y11MissingValidatorSyncer) MissingValidatorInfoHashes() [][]byte {
	return [][]byte{[]byte("missing-ordinary-validator")}
}

// Identical source on both trees, with the Node factory's configured mode.
func TestY11R5OrdinaryValidatorInfoErrorIdentity(t *testing.T) {
	args := getSyncValidatorStatusArgs()
	configured := reflect.ValueOf(&args).Elem().FieldByName("DRWAConfigured")
	if configured.IsValid() {
		configured.SetBool(true)
	}
	svs, err := NewSyncValidatorStatus(args)
	if err != nil {
		t.Fatal(err)
	}
	svs.miniBlocksSyncer = &epochStartMocks.PendingMiniBlockSyncHandlerStub{
		GetMiniBlocksCalled: func() (map[string]*block.MiniBlock, error) {
			return map[string]*block.MiniBlock{"ordinary-peer": {Type: block.PeerBlock}}, nil
		},
	}
	missing := errors.New("ordinary validator info unavailable")
	svs.transactionsSyncer = &y11MissingValidatorSyncer{TransactionsSyncHandlerMock: syncer.TransactionsSyncHandlerMock{
		SyncTransactionsForCalled: func(map[string]*block.MiniBlock, uint32, context.Context) error { return missing },
	}}
	svs.enableEpochsHandler = &enableEpochsHandlerMock.EnableEpochsHandlerStub{
		IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.RefactorPeersMiniBlocksFlag },
	}
	meta := &block.MetaBlock{Epoch: 1, MiniBlockHeaders: []block.MiniBlockHeader{{Hash: []byte("ordinary-peer"), Type: block.PeerBlock}}}
	_, _, got := svs.getPeerBlockBodyForMeta(meta)
	if !errors.Is(got, missing) {
		t.Fatalf("ordinary error identity changed: %v", got)
	}
	if got.Error() != missing.Error() {
		t.Errorf("ordinary error text changed: %q", got.Error())
	}
}
