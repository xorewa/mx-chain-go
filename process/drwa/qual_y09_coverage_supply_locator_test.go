package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y09LocatorMainFault struct {
	common.Trie
	mode string
	err  error
}

func (t *y09LocatorMainFault) Recreate(root common.RootHashHolder) (common.Trie, error) {
	switch t.mode {
	case "recreate error":
		return nil, t.err
	case "recreate nil":
		return nil, nil
	}
	view, err := t.Trie.Recreate(root)
	if err != nil {
		return nil, err
	}
	return &y09LocatorViewFault{Trie: view, mode: t.mode, err: t.err}, nil
}

type y09LocatorViewFault struct {
	common.Trie
	mode string
	err  error
}

func (t *y09LocatorViewFault) RootHash() ([]byte, error) {
	if t.mode == "wrong view root" {
		return bytes.Repeat([]byte{0x99}, 32), nil
	}
	return t.Trie.RootHash()
}

func (t *y09LocatorViewFault) Get(key []byte) ([]byte, uint32, error) {
	if t.mode == "system account read error" && bytes.Equal(key, core.SystemAccountAddress) {
		return nil, 0, t.err
	}
	return t.Trie.Get(key)
}

func TestQualY09NativeSupplyLocatorRefusesSelectedTrieFaults(t *testing.T) {
	args := qualReaderArgs(false)
	db := qualGenesisAccountsFromArgs(t, args)
	root, err := db.RootHash()
	require.NoError(t, err)
	main, err := db.GetTrie(root)
	require.NoError(t, err)
	checkpoint := holders.NewDefaultRootHashesHolder(root)
	retained := func() ([]common.RootHashHolder, error) { return []common.RootHashHolder{checkpoint}, nil }
	localCause := errors.New("selected native trie unavailable")
	for _, tc := range []struct {
		name, mode string
		fault      error
		wantCause  error
		wantClass  vm.DRWAErrorClass
	}{
		{"recreate fault", "recreate error", vm.DRWALocalRecordFault("native trie", localCause), localCause, vm.DRWANodeLocal},
		{"nil recreated view", "recreate nil", nil, errSupplyPositionRecord, vm.DRWADeterministic},
		{"wrong selected root", "wrong view root", nil, errSupplyPositionRecord, vm.DRWADeterministic},
		{"system account read fault", "system account read error", vm.DRWALocalRecordFault("system account", localCause), localCause, vm.DRWANodeLocal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			faultMain := &y09LocatorMainFault{Trie: main, mode: tc.mode, err: tc.fault}
			locate, err := NewNativeSupplyPositionLocator(faultMain, args.Marshaller, args.Hasher, args.EnableEpochsHandler,
				retained, 4096, 32, 1, 1, 1024)
			require.NoError(t, err)
			locators, err := locate(checkpoint)
			require.ErrorIs(t, err, tc.wantCause)
			require.Nil(t, locators, "no partial inventory escapes a selected trie fault")
			require.Equal(t, tc.wantClass, vm.ClassOfDRWAError(err))
		})
	}
}
