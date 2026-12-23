package bootstrap

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	epochStartMocks "github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks/epochStart"
)

type y11MissingMiniBlockSyncer struct {
	epochStartMocks.PendingMiniBlockSyncHandlerStub
}

func (*y11MissingMiniBlockSyncer) MissingMiniBlockHashes() [][]byte {
	return [][]byte{[]byte("missing-ordinary-peer-miniblock")}
}

// Identical source on both trees. Reflection matches the Node factory's
// configured DRWA mode while retaining the same ordinary peer-block input.
func TestY11R5OrdinaryPeerMiniBlockErrorIdentity(t *testing.T) {
	args := getSyncValidatorStatusArgs()
	configured := reflect.ValueOf(&args).Elem().FieldByName("DRWAConfigured")
	if configured.IsValid() {
		configured.SetBool(true)
	}
	svs, err := NewSyncValidatorStatus(args)
	if err != nil {
		t.Fatal(err)
	}
	missing := errors.New("ordinary peer miniblock unavailable")
	svs.miniBlocksSyncer = &y11MissingMiniBlockSyncer{PendingMiniBlockSyncHandlerStub: epochStartMocks.PendingMiniBlockSyncHandlerStub{
		SyncPendingMiniBlocksCalled: func([]data.MiniBlockHeaderHandler, context.Context) error { return missing },
	}}
	meta := &block.MetaBlock{Epoch: 1, MiniBlockHeaders: []block.MiniBlockHeader{{Hash: []byte("ordinary-peer"), Type: block.PeerBlock}}}
	_, _, got := svs.getPeerBlockBodyForMeta(meta)
	if !errors.Is(got, missing) {
		t.Fatalf("ordinary error identity changed: %v", got)
	}
	if got.Error() != missing.Error() {
		t.Errorf("ordinary error text changed: %q", got.Error())
	}
}
