package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/storageManager"
	"github.com/stretchr/testify/require"
)

// S67-SYN-1 admits sixteen ever-regulated tokens. The additional R1 specimen
// choice is one position record per token and one hundred total system-account
// leaves, each bounded by the selected 4096-byte record ceiling. This test
// measures the exact native scanner at that stated choice; it does not select
// a production limit or claim other native classes fit this inventory.
func TestQualX60S67NativeLocatorMaximumInputMeasurement(t *testing.T) {
	args := qualReaderArgs(false)
	disk := integrationtests.CreateStorer(filepath.Join(t.TempDir(), "native"))
	t.Cleanup(func() { require.NoError(t, disk.Close()) })
	manager := args.StorageManager.(*storageManager.StorageManagerStub)
	manager.GetCalled, manager.GetFromCurrentEpochCalled, manager.PutCalled = disk.Get, disk.Get, disk.Put
	db := qualGenesisAccountsFromArgs(t, args)
	records, err := newRootLeafRecords(&registrationRecords{marshaller: args.Marshaller, hasher: args.Hasher, maxBytes: 4096}, 32)
	require.NoError(t, err)
	system, err := db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	owner := system.(state.UserAccountHandler)
	var scanBytes uint64
	put := func(key, value []byte) {
		require.LessOrEqual(t, len(value), 4096)
		require.NoError(t, owner.SaveKeyValue(key, value))
		scanBytes += uint64(len(key) + len(value))
	}
	for i := 0; i < 16; i++ {
		token := []byte(fmt.Sprintf("TOK%02d-abcdef", i))
		supply, encodeErr := records.encodeSupplyRecord(&initializedSupplyState{token: token, family: core.NonFungibleV2,
			origin: core.SystemAccountAddress, accounting: &supplyAccounting{new(big.Int), new(big.Int), 0}, nonceRoot: common.EmptyTrieHash})
		require.NoError(t, encodeErr)
		key, keyErr := records.outerKey(supplyStatePrefix, token)
		require.NoError(t, keyErr)
		put(key, supply)
		position, encodeErr := records.encodePositionRecord(&initializedPositionState{token: token, family: core.NonFungibleV2,
			root: common.EmptyTrieHash, quantity: new(big.Int)})
		require.NoError(t, encodeErr)
		key, keyErr = records.outerKey(positionTrackingPrefix, token)
		require.NoError(t, keyErr)
		put(key, position)
	}
	for i := 0; i < 68; i++ {
		label := []byte(fmt.Sprintf("ordinary-%02d", i))
		key := append(label, bytes.Repeat([]byte{'k'}, 4096-len(label))...)
		put(key, bytes.Repeat([]byte{byte(i + 1)}, 4096))
	}
	require.NoError(t, db.SaveAccount(owner))
	root, err := db.Commit()
	require.NoError(t, err)
	main, err := db.GetTrie(root)
	require.NoError(t, err)
	require.NotNil(t, main)
	require.Positive(t, scanBytes)
	// This scanner fixture uses a current native trie storage stub. The real
	// pre-adapter factory fixture separately covers epoch-addressed recreation.
	checkpoint := holders.NewDefaultRootHashesHolder(root)
	retained := func() ([]common.RootHashHolder, error) { return []common.RootHashHolder{checkpoint}, nil }
	open := func(maxLocators int, maxBytes uint64) func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
		locate, openErr := NewNativeSupplyPositionLocator(main, args.Marshaller, args.Hasher, args.EnableEpochsHandler,
			retained, 4096, 32, maxLocators, 1, maxBytes)
		require.NoError(t, openErr)
		return locate
	}
	locators, err := open(32, scanBytes)(checkpoint)
	require.NoError(t, err)
	require.Len(t, locators, 32)
	_, err = open(31, scanBytes)(checkpoint)
	require.Error(t, err, "a one-locator shortfall refuses without a partial set")
	_, err = open(32, scanBytes-1)(checkpoint)
	require.Error(t, err, "a one-byte shortfall refuses without a partial set")
	t.Logf("S67-SYN-1 R1 specimen native scanner: tokens=16 position_records_per_token=1 total_leaves=100 locators=%d scan_bytes=%d", len(locators), scanBytes)
}

func TestQualX60NativeSupplyPositionLocatorRefusals(t *testing.T) {
	args := qualReaderArgs(false)
	db := qualGenesisAccountsFromArgs(t, args)
	root, err := db.RootHash()
	require.NoError(t, err)
	main, err := db.GetTrie(root)
	require.NoError(t, err)
	checkpoint := holders.NewDefaultRootHashesHolder(root)
	retained := func() ([]common.RootHashHolder, error) { return []common.RootHashHolder{checkpoint}, nil }
	open := func(m common.Trie, keep func() ([]common.RootHashHolder, error), records, amount, locators, checkpoints int, scan uint64) error {
		_, e := NewNativeSupplyPositionLocator(m, args.Marshaller, args.Hasher, args.EnableEpochsHandler,
			keep, records, amount, locators, checkpoints, scan)
		return e
	}
	for name, err := range map[string]error{
		"nil main":         open(nil, retained, 4096, 32, 1, 1, 1024),
		"nil retention":    open(main, nil, 4096, 32, 1, 1, 1024),
		"zero records":     open(main, retained, 0, 32, 1, 1, 1024),
		"zero amount":      open(main, retained, 4096, 0, 1, 1, 1024),
		"zero locators":    open(main, retained, 4096, 32, 0, 1, 1024),
		"zero checkpoints": open(main, retained, 4096, 32, 1, 0, 1024),
		"zero scan bytes":  open(main, retained, 4096, 32, 1, 1, 0),
	} {
		require.Error(t, err, name)
	}
	locate, err := NewNativeSupplyPositionLocator(main, args.Marshaller, args.Hasher, args.EnableEpochsHandler,
		retained, 4096, 32, 1, 1, 1024)
	require.NoError(t, err)
	empty, err := locate(checkpoint)
	require.NoError(t, err)
	require.Empty(t, empty, "a genuine empty main trie has no native owner records")
	for name, supplied := range map[string]common.RootHashHolder{
		"nil":                      nil,
		"short":                    holders.NewDefaultRootHashesHolder([]byte{1}),
		"noncanonical unset epoch": holders.NewRootHashHolder(root, core.OptionalUint32{Value: 1}),
	} {
		_, err = locate(supplied)
		require.Error(t, err, name)
	}
	for name, keep := range map[string]func() ([]common.RootHashHolder, error){
		"unavailable": func() ([]common.RootHashHolder, error) { return nil, errors.New("unavailable") },
		"empty":       func() ([]common.RootHashHolder, error) { return nil, nil },
		"nil member":  func() ([]common.RootHashHolder, error) { return []common.RootHashHolder{nil}, nil },
		"short member": func() ([]common.RootHashHolder, error) {
			return []common.RootHashHolder{holders.NewDefaultRootHashesHolder([]byte{1})}, nil
		},
		"noncanonical member": func() ([]common.RootHashHolder, error) {
			return []common.RootHashHolder{holders.NewRootHashHolder(root, core.OptionalUint32{Value: 1})}, nil
		},
	} {
		refuse, e := NewNativeSupplyPositionLocator(main, args.Marshaller, args.Hasher, args.EnableEpochsHandler,
			keep, 4096, 32, 1, 1, 1024)
		require.NoError(t, e)
		_, e = refuse(checkpoint)
		require.Error(t, e, name)
	}
}

type x60ChangingCheckpoint struct {
	first, later []byte
	epoch        core.OptionalUint32
	calls        int
}

func (h *x60ChangingCheckpoint) GetRootHash() []byte {
	h.calls++
	if h.calls == 1 {
		return h.first
	}
	return h.later
}

func (h *x60ChangingCheckpoint) GetEpoch() core.OptionalUint32 { return h.epoch }
func (h *x60ChangingCheckpoint) String() string                { return "changing checkpoint fixture" }
func (h *x60ChangingCheckpoint) IsInterfaceNil() bool          { return h == nil }

func TestQualX60NativeSupplyPositionLocatorCompleteAndBounded(t *testing.T) {
	for _, storageMode := range []string{"memory", "leveldb"} {
		for _, auto := range []bool{false, true} {
			t.Run(storageMode+"/"+map[bool]string{false: "original", true: "auto-balance"}[auto], func(t *testing.T) {
				args := qualReaderArgs(auto)
				if storageMode == "leveldb" {
					disk := integrationtests.CreateStorer(filepath.Join(t.TempDir(), "native"))
					t.Cleanup(func() { require.NoError(t, disk.Close()) })
					manager := args.StorageManager.(*storageManager.StorageManagerStub)
					manager.GetCalled, manager.GetFromCurrentEpochCalled, manager.PutCalled = disk.Get, disk.Get, disk.Put
				}
				db := qualGenesisAccountsFromArgs(t, args)
				records, err := newRootLeafRecords(&registrationRecords{marshaller: args.Marshaller, hasher: args.Hasher, maxBytes: 4096}, 32)
				require.NoError(t, err)
				system, err := db.LoadAccount(core.SystemAccountAddress)
				require.NoError(t, err)
				owner := system.(state.UserAccountHandler)
				put := func(prefix string, token, value []byte) []byte {
					key, e := records.outerKey(prefix, token)
					require.NoError(t, e)
					require.NoError(t, owner.SaveKeyValue(key, value))
					return key
				}
				ft := []byte("FUNG-abcdef")
				nft := []byte("NONC-abcdef")
				ftSupply, err := records.encodeSupplyRecord(&initializedSupplyState{token: ft, family: core.Fungible,
					origin: core.SystemAccountAddress, accounting: &supplyAccounting{new(big.Int), new(big.Int), 0}})
				require.NoError(t, err)
				nftSupply, err := records.encodeSupplyRecord(&initializedSupplyState{token: nft, family: core.NonFungibleV2,
					origin: core.SystemAccountAddress, accounting: &supplyAccounting{new(big.Int), new(big.Int), 0}, nonceRoot: common.EmptyTrieHash})
				require.NoError(t, err)
				ftPosition, err := records.encodePositionRecord(&initializedPositionState{token: ft, family: core.Fungible,
					root: common.EmptyTrieHash, quantity: new(big.Int)})
				require.NoError(t, err)
				nftPosition, err := records.encodePositionRecord(&initializedPositionState{token: nft, family: core.NonFungibleV2,
					root: common.EmptyTrieHash, quantity: new(big.Int)})
				require.NoError(t, err)
				ftSupplyKey := put(supplyStatePrefix, ft, ftSupply) // validated, but no child trie
				nftSupplyKey := put(supplyStatePrefix, nft, nftSupply)
				ftPositionKey := put(positionTrackingPrefix, ft, ftPosition)
				nftPositionKey := put(positionTrackingPrefix, nft, nftPosition)
				require.NoError(t, owner.SaveKeyValue([]byte("ordinary"), []byte("unchanged")))
				require.NoError(t, db.SaveAccount(owner))
				root, err := db.Commit()
				require.NoError(t, err)
				main, err := db.GetTrie(root)
				require.NoError(t, err)
				checkpoint := holders.NewDefaultRootHashesHolder(bytes.Clone(root))
				retained := func() ([]common.RootHashHolder, error) { return []common.RootHashHolder{checkpoint}, nil }
				open := func(maxLocators int, maxBytes uint64) func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
					locate, e := NewNativeSupplyPositionLocator(main, args.Marshaller, args.Hasher, args.EnableEpochsHandler,
						retained, 4096, 32, maxLocators, 2, maxBytes)
					require.NoError(t, e)
					return locate
				}
				locators, err := open(3, 1<<20)(checkpoint)
				require.NoError(t, err)
				require.Len(t, locators, 3)
				scanBytes := uint64(len(ftSupplyKey) + len(ftSupply) + len(nftSupplyKey) + len(nftSupply) +
					len(ftPositionKey) + len(ftPosition) + len(nftPositionKey) + len(nftPosition) +
					len("ordinary") + len("unchanged"))
				t.Logf("fixture-only: locators=3 checkpoints=1 scanBytes=%d", scanBytes)
				_, err = open(3, scanBytes)(checkpoint)
				require.NoError(t, err, "the exact fixture scan byte count fits")
				_, err = open(3, scanBytes-1)(checkpoint)
				require.Error(t, err, "one byte below the exact fixture scan count refuses")
				changing := &x60ChangingCheckpoint{first: root, later: bytes.Repeat([]byte{0xbb}, len(root)), epoch: checkpoint.GetEpoch()}
				stable, err := open(3, 1<<20)(changing)
				require.NoError(t, err, "the first authenticated identity is used throughout the scan")
				require.Equal(t, 1, changing.calls)
				require.Equal(t, locators, stable)
				want := map[string][]byte{string(nftSupplyKey): nftSupply, string(ftPositionKey): ftPosition, string(nftPositionKey): nftPosition}
				for _, locator := range locators {
					require.Equal(t, core.SystemAccountAddress, locator.Address)
					require.Equal(t, want[string(locator.Key)], locator.Record)
					delete(want, string(locator.Key))
				}
				require.Empty(t, want)
				_, err = open(2, 1<<20)(checkpoint)
				require.Error(t, err, "a capped traversal cannot return a partial inventory")
				_, err = open(3, 8)(checkpoint)
				require.Error(t, err, "a byte-capped traversal cannot return a partial inventory")
				_, err = open(3, 1<<20)(holders.NewRootHashHolder(root, core.OptionalUint32{Value: 8, HasValue: true}))
				require.Error(t, err, "the root alone does not authenticate its epoch")
				_, err = open(3, 1<<20)(holders.NewRootHashHolder(bytes.Repeat([]byte{0xaa}, len(root)), checkpoint.GetEpoch()))
				require.Error(t, err, "the epoch alone does not authenticate its root")
				for name, members := range map[string][]common.RootHashHolder{
					"too many": {checkpoint, holders.NewRootHashHolder(root, core.OptionalUint32{Value: 8, HasValue: true}),
						holders.NewRootHashHolder(root, core.OptionalUint32{Value: 9, HasValue: true})},
					"duplicate": {checkpoint, checkpoint},
				} {
					locate, e := NewNativeSupplyPositionLocator(main, args.Marshaller, args.Hasher, args.EnableEpochsHandler,
						func() ([]common.RootHashHolder, error) { return members, nil }, 4096, 32, 3, 2, 1<<20)
					require.NoError(t, e)
					_, e = locate(checkpoint)
					require.Error(t, e, name)
				}
				corrupt, err := db.GetExistingAccount(core.SystemAccountAddress)
				require.NoError(t, err)
				require.NoError(t, corrupt.(state.UserAccountHandler).SaveKeyValue(ftPositionKey, []byte("invalid structural record")))
				require.NoError(t, db.SaveAccount(corrupt))
				badRoot, err := db.Commit()
				require.NoError(t, err)
				badMain, err := db.GetTrie(badRoot)
				require.NoError(t, err)
				badCheckpoint := holders.NewRootHashHolder(badRoot, checkpoint.GetEpoch())
				badLocate, err := NewNativeSupplyPositionLocator(badMain, args.Marshaller, args.Hasher, args.EnableEpochsHandler,
					func() ([]common.RootHashHolder, error) { return []common.RootHashHolder{badCheckpoint}, nil },
					4096, 32, 3, 2, 1<<20)
				require.NoError(t, err)
				partial, err := badLocate(badCheckpoint)
				require.Error(t, err, "malformed native owner bytes refuse the complete inventory")
				require.Nil(t, partial)
				locators, err = open(3, 1<<20)(checkpoint)
				require.NoError(t, err, "the earlier checkpoint remains independently readable")
				require.Len(t, locators, 3)
				corruptSupply, err := db.GetExistingAccount(core.SystemAccountAddress)
				require.NoError(t, err)
				require.NoError(t, corruptSupply.(state.UserAccountHandler).SaveKeyValue(ftPositionKey, ftPosition))
				require.NoError(t, corruptSupply.(state.UserAccountHandler).SaveKeyValue(nftSupplyKey, []byte("invalid supply record")))
				require.NoError(t, db.SaveAccount(corruptSupply))
				badSupplyRoot, err := db.Commit()
				require.NoError(t, err)
				badSupplyMain, err := db.GetTrie(badSupplyRoot)
				require.NoError(t, err)
				badSupplyCheckpoint := holders.NewDefaultRootHashesHolder(badSupplyRoot)
				badSupplyLocate, err := NewNativeSupplyPositionLocator(badSupplyMain, args.Marshaller, args.Hasher, args.EnableEpochsHandler,
					func() ([]common.RootHashHolder, error) { return []common.RootHashHolder{badSupplyCheckpoint}, nil },
					4096, 32, 3, 2, 1<<20)
				require.NoError(t, err)
				partial, err = badSupplyLocate(badSupplyCheckpoint)
				require.Error(t, err, "malformed native supply bytes refuse the complete inventory")
				require.Nil(t, partial)
			})
		}
	}
}
