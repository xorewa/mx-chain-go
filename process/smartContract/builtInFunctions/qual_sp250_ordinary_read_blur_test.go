package builtInFunctions_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// SP2-50 ordinary controls for the B3c H native read duties G19.H and G20.H.
// The same file runs unchanged at the upstream pin 5123176d1f and at the
// candidate, over a real AccountsDB and trie. One stored data-trie leaf is
// replaced by bytes no trie node decodes from, so its next reader receives
// the trie's decode error, which core.IsGetNodeFromDBError does not
// recognise. Each case records the ordinary token's complete observable
// result. The expected records were measured at the pin; the candidate must
// reproduce them byte for byte. No DRWA component is involved.

const (
	sp250OrdinaryFT  = "ORDI-abcdef"
	sp250OrdinarySFT = "ITEM-abcdef"
)

var (
	sp250Local  = bytes.Repeat([]byte{1}, 32)
	sp250Peer   = append(bytes.Repeat([]byte{3}, 31), 1)
	sp250Remote = append(bytes.Repeat([]byte{4}, 31), 2)
)

type sp250OrdinaryWorld struct {
	db     *state.AccountsDB
	storer storage.Storer
	args   nativeBuiltins.ArgsCreateBuiltInFunctionContainer
}

func sp250Key(id string, nonce uint64) []byte {
	key := []byte(core.ProtectedKeyPrefix + core.ESDTKeyIdentifier + id)
	if nonce != 0 {
		key = append(key, new(big.Int).SetUint64(nonce).Bytes()...)
	}
	return key
}

func sp250Metadata() *esdt.MetaData {
	return &esdt.MetaData{Nonce: 1, Name: []byte("ordinary metadata"), URIs: [][]byte{[]byte("ordinary uri")}}
}

func newSP250OrdinaryWorld(t *testing.T, flags ...core.EnableEpochFlag) *sp250OrdinaryWorld {
	t.Helper()
	storer := testscommon.CreateMemUnit()
	db := integrationtests.CreateAccountsDB(storer, enableEpochsHandlerMock.NewEnableEpochsHandlerStub())
	coordinator, err := sharding.NewMultiShardCoordinator(3, 1)
	require.NoError(t, err)
	gas := make(map[string]map[string]uint64)
	for name, value := range map[string]interface{}{"BaseOperationCost": vmcommon.BaseOperationCost{}, "BuiltInCost": vmcommon.BuiltInCost{}} {
		gas[name] = make(map[string]uint64)
		typ := reflect.TypeOf(value)
		for i := 0; i < typ.NumField(); i++ {
			gas[name][typ.Field(i).Name] = 7
		}
	}
	enabled := append([]core.EnableEpochFlag{nativeBuiltins.SaveToSystemAccountFlag, nativeBuiltins.SendAlwaysFlag,
		nativeBuiltins.ESDTNFTImprovementV1Flag, nativeBuiltins.CheckTransferFlag, nativeBuiltins.CheckCorrectTokenIDForTransferRoleFlag}, flags...)
	args := nativeBuiltins.ArgsCreateBuiltInFunctionContainer{
		Accounts: db, Marshalizer: integrationtests.TestMarshalizer, ShardCoordinator: coordinator,
		MapDNSAddresses: map[string]struct{}{}, MapDNSV2Addresses: map[string]struct{}{}, GasMap: gas,
		EnableEpochsHandler:   enableEpochsHandlerMock.NewEnableEpochsHandlerStub(enabled...),
		GuardedAccountHandler: &guardianMocks.GuardedAccountHandlerStub{}, MaxNumOfAddressesForTransferRole: 100,
		ConfigAddress: bytes.Clone(sp250Local),
	}
	w := &sp250OrdinaryWorld{db: db, storer: storer, args: args}
	for i, address := range [][]byte{sp250Local, sp250Peer, core.SystemAccountAddress} {
		require.Equal(t, uint32(1), coordinator.ComputeId(address))
		account, err := db.LoadAccount(address)
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		value := []int64{100, 20, 120}[i]
		if i < 2 {
			raw, err := args.Marshalizer.Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(value)})
			require.NoError(t, err)
			require.NoError(t, user.SaveKeyValue(sp250Key(sp250OrdinaryFT, 0), raw))
		}
		raw, err := args.Marshalizer.Marshal(&esdt.ESDigitalToken{Type: uint32(core.SemiFungible), Value: big.NewInt(value), TokenMetaData: sp250Metadata()})
		require.NoError(t, err)
		require.NoError(t, user.SaveKeyValue(sp250Key(sp250OrdinarySFT, 1), raw))
		// A sibling keeps every token leaf out of the eagerly decoded root.
		require.NoError(t, user.SaveKeyValue([]byte("sp250/sibling"), []byte{1}))
		require.NoError(t, db.SaveAccount(account))
	}
	_, err = db.Commit()
	require.NoError(t, err)
	return w
}

// corrupt replaces the stored encoding of the leaf holding key in address's
// data trie. A detached trie view locates it, so the AccountsDB's own cached
// data tries still resolve it from the store.
func (w *sp250OrdinaryWorld) corrupt(t *testing.T, address, key []byte) {
	t.Helper()
	account, err := w.db.GetExistingAccount(address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	detached, err := user.DataTrie().(common.Trie).Recreate(holders.NewDefaultRootHashesHolder(user.GetRootHash()))
	require.NoError(t, err)
	proof, _, err := detached.GetProof(key)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(proof), 2)
	leaf := proof[len(proof)-1]
	hash := integrationtests.TestHasher.Compute(string(leaf))
	stored, err := w.storer.Get(hash)
	require.NoError(t, err)
	require.Equal(t, leaf, stored)
	require.NoError(t, w.storer.Put(hash, []byte{0xEE}))
}

func (w *sp250OrdinaryWorld) function(t *testing.T, name string) vmcommon.BuiltinFunction {
	t.Helper()
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(w.args)
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	require.NoError(t, creator.SetPayableHandler(&testscommon.BlockChainHookStub{IsPayableCalled: func([]byte, []byte) (bool, error) { return true, nil }}))
	fn, err := creator.BuiltInFunctionContainer().Get(name)
	require.NoError(t, err)
	return fn
}

func (w *sp250OrdinaryWorld) user(t *testing.T, address []byte) vmcommon.UserAccountHandler {
	t.Helper()
	account, err := w.db.LoadAccount(address)
	require.NoError(t, err)
	return account.(vmcommon.UserAccountHandler)
}

// sp250OrdinaryRecord is the complete observable result of one ordinary read
// case: the built-in's error and output, the native save of the touched
// account, and the stored value afterwards (or the read error).
func sp250OrdinaryRecord(t *testing.T, w *sp250OrdinaryWorld, output *vmcommon.VMOutput, err error, saved vmcommon.UserAccountHandler, address, key []byte) string {
	t.Helper()
	encoded, e := json.Marshal(output)
	require.NoError(t, e)
	saveErr := error(nil)
	if err == nil && saved != nil {
		saveErr = w.db.SaveAccount(saved)
	}
	after := "unread"
	account, e := w.db.GetExistingAccount(address)
	if e != nil {
		after = "load: " + e.Error()
	} else {
		raw, _, e := account.(vmcommon.UserAccountHandler).AccountDataHandler().RetrieveValue(key)
		if e != nil {
			after = "read: " + e.Error()
		} else {
			after = hex.EncodeToString(raw)
		}
	}
	return fmt.Sprintf("err=%v|output=%s|save=%v|after=%s", err, encoded, saveErr, after)
}

// sp250OnceAccounts fails exactly one read of key in address's account with a
// non-database error and reads normally afterwards: only the first reader of
// key sees the fault.
type sp250OnceAccounts struct {
	vmcommon.AccountsAdapter
	address, key []byte
	hits         int
}
type sp250OnceUser struct {
	vmcommon.UserAccountHandler
	a *sp250OnceAccounts
}
type sp250OnceData struct {
	vmcommon.AccountDataHandler
	a *sp250OnceAccounts
}

var errSP250OrdinaryRead = errors.New("ordinary non-database read failure")

func (a *sp250OnceAccounts) wrap(account vmcommon.AccountHandler, err error) (vmcommon.AccountHandler, error) {
	if u, ok := account.(vmcommon.UserAccountHandler); err == nil && ok && bytes.Equal(u.AddressBytes(), a.address) {
		return &sp250OnceUser{u, a}, nil
	}
	return account, err
}
func (a *sp250OnceAccounts) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	return a.wrap(a.AccountsAdapter.LoadAccount(address))
}
func (a *sp250OnceAccounts) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	return a.wrap(a.AccountsAdapter.GetExistingAccount(address))
}
func (a *sp250OnceAccounts) SaveAccount(account vmcommon.AccountHandler) error {
	if u, ok := account.(*sp250OnceUser); ok {
		account = u.UserAccountHandler
	}
	return a.AccountsAdapter.SaveAccount(account)
}
func (u *sp250OnceUser) AccountDataHandler() vmcommon.AccountDataHandler {
	return &sp250OnceData{u.UserAccountHandler.AccountDataHandler(), u.a}
}
func (d *sp250OnceData) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if d.a.hits == 0 && bytes.Equal(key, d.a.key) {
		d.a.hits++
		return nil, 0, errSP250OrdinaryRead
	}
	return d.AccountDataHandler.RetrieveValue(key)
}

func TestQualSP250OrdinaryNativeReadBlur(t *testing.T) {
	for _, tc := range []struct {
		name, digest string
		run          func(t *testing.T) string
	}{
		// G19.H fungible-read: the ordinary sender's balance leaf is unreadable.
		{"fungible-read", "8f132a57e1d4e0ecac3c1660935625fc61c644ff9a8e8983f75fffb118eade0f", func(t *testing.T) string {
			w := newSP250OrdinaryWorld(t)
			w.corrupt(t, sp250Local, sp250Key(sp250OrdinaryFT, 0))
			fn := w.function(t, core.BuiltInFunctionESDTTransfer)
			sender, receiver := w.user(t, sp250Local), w.user(t, sp250Peer)
			input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: sp250Local, CallValue: big.NewInt(0),
				GasProvided: 20000, Arguments: [][]byte{[]byte(sp250OrdinaryFT), {10}}}, RecipientAddr: sp250Peer, Function: core.BuiltInFunctionESDTTransfer}
			output, err := fn.ProcessBuiltinFunction(sender, receiver, input)
			return sp250OrdinaryRecord(t, w, output, err, receiver, sp250Peer, sp250Key(sp250OrdinaryFT, 0))
		}},
		// G19.H destination-read: the ordinary receiver's existing item leaf is
		// unreadable when a cross-shard transfer arrives.
		{"destination-read", "fd5f7d1af33e242131cbb7b79468c162b3bcc693c0d54732e7e26faca2e4381b", func(t *testing.T) string {
			w := newSP250OrdinaryWorld(t)
			w.corrupt(t, sp250Peer, sp250Key(sp250OrdinarySFT, 1))
			fn := w.function(t, core.BuiltInFunctionESDTNFTTransfer)
			payload, err := w.args.Marshalizer.Marshal(&esdt.ESDigitalToken{Type: uint32(core.SemiFungible), Value: big.NewInt(10), TokenMetaData: sp250Metadata()})
			require.NoError(t, err)
			receiver := w.user(t, sp250Peer)
			input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: sp250Remote, CallValue: big.NewInt(0),
				GasProvided: 20000, Arguments: [][]byte{[]byte(sp250OrdinarySFT), {1}, {10}, payload}}, RecipientAddr: sp250Peer, Function: core.BuiltInFunctionESDTNFTTransfer}
			output, err := fn.ProcessBuiltinFunction(nil, receiver, input)
			return sp250OrdinaryRecord(t, w, output, err, receiver, sp250Peer, sp250Key(sp250OrdinarySFT, 1))
		}},
		// G20.H nft-metadata-read: the ordinary item's system-account metadata
		// leaf is unreadable when a compact cross-shard transfer arrives.
		{"nft-metadata-read", "e7521e62105fbb2fb4a63092312bb6847163444da5d8eef7aa4471383dc06c33", func(t *testing.T) string {
			w := newSP250OrdinaryWorld(t, nativeBuiltins.DynamicEsdtFlag)
			w.corrupt(t, core.SystemAccountAddress, sp250Key(sp250OrdinarySFT, 1))
			fn := w.function(t, core.BuiltInFunctionESDTNFTTransfer)
			receiver := w.user(t, sp250Peer)
			input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: sp250Remote, CallValue: big.NewInt(0),
				GasProvided: 20000, Arguments: [][]byte{[]byte(sp250OrdinarySFT), {1}, {10}, {0}}}, RecipientAddr: sp250Peer, Function: core.BuiltInFunctionESDTNFTTransfer}
			output, err := fn.ProcessBuiltinFunction(nil, receiver, input)
			return sp250OrdinaryRecord(t, w, output, err, receiver, sp250Peer, sp250Key(sp250OrdinarySFT, 1))
		}},
		// G20.H nft-metadata-read, retained form: only the receiver's compact
		// metadata read of the system account fails; later readers succeed.
		{"nft-metadata-read-once", "7bfb16e82cffd919e28314b2a3e0aea6f13cdcb301c248157148007f868365ee", func(t *testing.T) string {
			w := newSP250OrdinaryWorld(t, nativeBuiltins.DynamicEsdtFlag)
			once := &sp250OnceAccounts{AccountsAdapter: w.db, address: core.SystemAccountAddress, key: sp250Key(sp250OrdinarySFT, 1)}
			w.args.Accounts = once
			fn := w.function(t, core.BuiltInFunctionESDTNFTTransfer)
			receiver := w.user(t, sp250Peer)
			input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: sp250Remote, CallValue: big.NewInt(0),
				GasProvided: 20000, Arguments: [][]byte{[]byte(sp250OrdinarySFT), {1}, {10}, {0}}}, RecipientAddr: sp250Peer, Function: core.BuiltInFunctionESDTNFTTransfer}
			output, err := fn.ProcessBuiltinFunction(nil, receiver, input)
			require.Equal(t, 1, once.hits)
			return sp250OrdinaryRecord(t, w, output, err, receiver, sp250Peer, sp250Key(sp250OrdinarySFT, 1))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := tc.run(t)
			sum := sha256.Sum256([]byte(record))
			t.Logf("SP250_ORDINARY_READ %s %s %s", tc.name, hex.EncodeToString(sum[:]), record)
			require.Equal(t, tc.digest, hex.EncodeToString(sum[:]))
		})
	}
}
