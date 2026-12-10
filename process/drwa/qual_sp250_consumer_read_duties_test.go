package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/trie"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// SP2-50 B3c H fail-closed consumer duties (tracker row SP2-50, owner
// Decision 1): every DRWA value path of this row that uses an affected native
// read treats that read's failure as a denial. The faults below are the
// retained failure class: a read error that core.IsGetNodeFromDBError does not
// recognise, which the native helpers blur with absence or zero. The ordinary
// token's upstream result for the same fault is pinned by
// TestQualSP250OrdinaryNativeReadBlur (process/smartContract/builtInFunctions)
// and TestQualSP250OrdinarySystemContextBalanceRead (vm/systemSmartContracts),
// which run unchanged at 5123176d1f; TestQualSP250OrdinaryReadsUnderAdmission
// shows the candidate's ordinary path keeps those results.

// qualSP250Fault is one data-trie leaf of a holder's account in the real trie
// backing store: its stored encoding and the hash it is stored under.
type qualSP250Fault struct {
	backing    *testscommon.MemDbMock
	hash, leaf []byte
}

// qualSP250PrepareFault seeds what every fault of this file needs and nothing
// else: a sibling key keeps the leaf that holds key in address's account out
// of the eagerly decoded root, the state is committed, and a detached trie
// view locates that leaf, so the AccountsDB's cached data trie still resolves
// it from the store. A healthy control runs on exactly this seed.
func qualSP250PrepareFault(t *testing.T, db *state.AccountsDB, backing *testscommon.MemDbMock, address, key []byte) *qualSP250Fault {
	t.Helper()
	account, err := db.LoadAccount(address)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("sp250/sibling"), []byte{1}))
	require.NoError(t, db.SaveAccount(account))
	_, err = db.Commit()
	require.NoError(t, err)
	account, err = db.GetExistingAccount(address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	detached, err := user.DataTrie().(common.Trie).Recreate(holders.NewDefaultRootHashesHolder(user.GetRootHash()))
	require.NoError(t, err)
	proof, _, err := detached.GetProof(key)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(proof), 2)
	leaf := bytes.Clone(proof[len(proof)-1])
	hash := blake2b.NewBlake2b().Compute(string(leaf))
	stored, err := backing.Get(hash)
	require.NoError(t, err)
	require.Equal(t, leaf, stored)
	return &qualSP250Fault{backing: backing, hash: hash, leaf: leaf}
}

// inject replaces the leaf's stored encoding with a byte string no trie node
// decodes from; the next reader of the key receives trie.ErrInvalidNode.
func (x *qualSP250Fault) inject(t *testing.T) {
	t.Helper()
	require.NoError(t, x.backing.Put(x.hash, []byte{0xEE}))
	require.False(t, core.IsGetNodeFromDBError(trie.ErrInvalidNode))
}

// restore puts the leaf's original encoding back, so the persisted state can
// be read again after a refusal.
func (x *qualSP250Fault) restore(t *testing.T) {
	t.Helper()
	require.NoError(t, x.backing.Put(x.hash, bytes.Clone(x.leaf)))
}

// qualSP250ReadFault prepares and injects the fault on key in address's
// account (see qualSP250PrepareFault and inject).
func qualSP250ReadFault(t *testing.T, db *state.AccountsDB, backing *testscommon.MemDbMock, address, key []byte) *qualSP250Fault {
	t.Helper()
	x := qualSP250PrepareFault(t, db, backing, address, key)
	x.inject(t)
	return x
}

// qualSP250NativeValue reads address's native ESDT value under key through the
// real account readback: account load, data-trie RetrieveValue and ESDT
// decoding. It reads the holder's own token leaf, never a DRWA position
// record. An absent key is the native zero; so is an account with no data
// root at all, the exact condition (state.ErrNilTrie with an empty root hash)
// that native ESDT readers read as absence.
func qualSP250NativeValue(t *testing.T, s state.AccountsAdapter, m marshal.Marshalizer, address, key []byte) uint64 {
	t.Helper()
	account, err := s.GetExistingAccount(address)
	require.NoError(t, err)
	user := account.(vmcommon.UserAccountHandler)
	raw, _, err := user.AccountDataHandler().RetrieveValue(key)
	if err == state.ErrNilTrie && len(user.GetRootHash()) == 0 {
		return 0
	}
	require.NoError(t, err)
	if len(raw) == 0 {
		return 0
	}
	value := &esdt.ESDigitalToken{}
	require.NoError(t, m.Unmarshal(value, raw))
	require.True(t, value.Value.IsUint64())
	return value.Value.Uint64()
}

// qualSP250StillFaulted proves the fault is still in place after a refusal:
// the same native readback of key fails with the read's own error.
func qualSP250StillFaulted(t *testing.T, s state.AccountsAdapter, address, key []byte) {
	t.Helper()
	account, err := s.GetExistingAccount(address)
	require.NoError(t, err)
	_, _, err = account.(vmcommon.UserAccountHandler).AccountDataHandler().RetrieveValue(key)
	require.ErrorIs(t, err, trie.ErrInvalidNode)
	require.EqualError(t, err, qualSP250ReadError(key))
}

// qualSP250ReadError is the exact error the native trie returns for key.
func qualSP250ReadError(key []byte) string {
	return "trie get error: invalid node, for key " + hex.EncodeToString(key)
}

func qualSP250ESDTKey(token []byte, nonce byte) []byte {
	key := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...)
	if nonce != 0 {
		key = append(key, nonce)
	}
	return key
}

// qualSP250DirectRun is directRouteFixture.run with access to the actual
// single-use native operation, so a test can prove which guard retained it.
func qualSP250DirectRun(t *testing.T, f *directRouteFixture) (out *vmcommon.VMOutput, gas uint64, op *routeNativeOperation, err error) {
	t.Helper()
	w := f.w
	op, err = newRouteNativeOperation(w.args, f.input.Function, func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
		return &routeOperationTestPayable{}, nil
	})
	require.NoError(t, err)
	route, err := newDirectHolderRoute(w.reader, op, f.source, f.host)
	require.NoError(t, err)
	err = w.owner.executeOwned(func(owner *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		var e error
		out, gas, e = route.executeWithNativeAccounts(owner, w.setup.context, f.tx, f.input, f.binding)
		if e != nil {
			return nil, e
		}
		return []*vmcommon.VMOutput{out}, nil
	})
	return
}

// qualSP250RouteDenied runs the actual direct-holder route and proves the
// exact read error, retained by the operation's guard, no output, no state
// change and no policy evaluation. key is the trie key whose read failed.
func qualSP250RouteDenied(t *testing.T, f *directRouteFixture, key []byte, source, destination uint64) {
	t.Helper()
	w := f.w
	root, err := w.db.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal, outputs := w.db.JournalLen(), len(w.owner.outputs)
	out, gas, op, err := qualSP250DirectRun(t, f)
	require.ErrorIs(t, err, trie.ErrInvalidNode)
	require.EqualError(t, err, qualSP250ReadError(key))
	require.EqualError(t, op.guard.first, qualSP250ReadError(key))
	require.Nil(t, out)
	require.EqualValues(t, 19, gas)
	require.Equal(t, 1, f.host.preludes)
	require.Equal(t, 1, f.host.quotes)
	require.Zero(t, f.host.checks)
	after, err := w.db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.db.JournalLen())
	require.Len(t, w.owner.outputs, outputs)
	require.EqualValues(t, source, w.position(0, f.tx.SndAddr))
	require.EqualValues(t, destination, w.position(0, f.tx.RcvAddr))
}

// G19.H fungible-read and G19.H destination-read on the DRWA-governed FT
// direct-holder route. The sibling-only control proves the fault helper alone
// leaves the route admissible; each fault then denies with the read's own
// error. The upstream native FT reader would have read zero (source:
// "insufficient funds") or a new empty token (destination: a blurred credit).
func TestQualSP250DirectHolderReadFaultsDeny(t *testing.T) {
	t.Run("sibling-only-control", func(t *testing.T) {
		f := directRouteWorld(t)
		w := f.w
		require.NoError(t, w.move(w.input(core.BuiltInFunctionESDTTransfer, w.origin, f.tx.RcvAddr, w.token, []byte{3})))
		w.refresh(t)
		for _, holder := range [][]byte{f.tx.SndAddr, f.tx.RcvAddr} {
			account, err := w.db.LoadAccount(holder)
			require.NoError(t, err)
			require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("sp250/sibling"), []byte{1}))
			require.NoError(t, w.db.SaveAccount(account))
		}
		_, err := w.db.Commit()
		require.NoError(t, err)
		out, gas, err := f.run(t)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, out.ReturnCode)
		require.EqualValues(t, 19, gas)
		require.Equal(t, 1, f.host.checks)
		require.EqualValues(t, 7, w.position(0, f.tx.SndAddr))
		require.EqualValues(t, 8, w.position(0, f.tx.RcvAddr))
	})
	// Each faulted case and its healthy control share one seed; only the
	// injected fault differs. Native balances are read back from the holders'
	// own token leaves (qualSP250NativeValue), independently of positions.
	for _, tc := range []struct {
		name        string
		destination bool
		// seeded native and position quantities of source and destination
		source, dest uint64
	}{
		{"G19.H-fungible-read/source", false, 12, 0},
		{"G19.H-destination-read/destination", true, 12, 3},
	} {
		for _, fault := range []bool{false, true} {
			name := tc.name
			if !fault {
				name += "-healthy-control"
			}
			t.Run(name, func(t *testing.T) {
				f := directRouteWorld(t)
				w := f.w
				holder := f.tx.SndAddr
				if tc.destination {
					require.NoError(t, w.move(w.input(core.BuiltInFunctionESDTTransfer, w.origin, f.tx.RcvAddr, w.token, []byte{3})))
					w.refresh(t)
					holder = f.tx.RcvAddr
				}
				key := qualSP250ESDTKey(w.token, 0)
				x := qualSP250PrepareFault(t, w.db, w.setup.x.f.store.backing, holder, key)
				native := func(address []byte) uint64 {
					return qualSP250NativeValue(t, w.db, w.args.Marshalizer, address, key)
				}
				if !fault {
					out, gas, op, err := qualSP250DirectRun(t, f)
					require.NoError(t, err)
					require.Nil(t, op.guard.first)
					require.Equal(t, vmcommon.Ok, out.ReturnCode)
					require.EqualValues(t, 19, gas)
					require.Equal(t, 1, f.host.checks)
					require.EqualValues(t, tc.source-5, w.position(0, f.tx.SndAddr))
					require.EqualValues(t, tc.dest+5, w.position(0, f.tx.RcvAddr))
					require.EqualValues(t, tc.source-5, native(f.tx.SndAddr))
					require.EqualValues(t, tc.dest+5, native(f.tx.RcvAddr))
					return
				}
				x.inject(t)
				qualSP250RouteDenied(t, f, key, tc.source, tc.dest)
				qualSP250StillFaulted(t, w.db, holder, key)
				x.restore(t)
				require.EqualValues(t, tc.source, native(f.tx.SndAddr))
				require.EqualValues(t, tc.dest, native(f.tx.RcvAddr))
			})
		}
	}
}

// qualSP250BatchRun is sp247Run with access to the actual single-use native
// operation, so a test can also prove which guard retained the failure.
func qualSP250BatchRun(t *testing.T, f *routeOperationTestFixture, s state.AccountsAdapter, h *sp247Host, receive bool) (*vmcommon.VMOutput, *routeNativeOperation, error) {
	t.Helper()
	b, e := NewRollbackContainment(s)
	require.NoError(t, e)
	c := sp247Codec(t, s)
	f.args.Accounts = s
	o := f.operation(t)
	var output *vmcommon.VMOutput
	e = b.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		var err error
		if receive {
			output, err = o.receiveOrderedBatch(op, b, c, h, f.input, []byte("fixture canonical proof"), f.resolve, 8, 32)
		} else {
			output, err = o.executeOrderedBatch(op, b, c, h, f.input, f.resolve, 8, 32)
		}
		if err != nil || output == nil {
			return nil, err
		}
		return []*vmcommon.VMOutput{output}, nil
	})
	if e != nil {
		return nil, o, e
	}
	_, outputs, e := b.Commit()
	require.NoError(t, e)
	if len(outputs) > 0 {
		return outputs[0], o, nil
	}
	return nil, o, nil
}

// G19.H on the regulated ordered batch: here the native readers themselves
// (getESDTDataFromKey for the FT leg on the source, GetESDTNFTTokenOnDestination
// for the regulated item on a same-shard destination) are the first consumers
// of the failing read, not a DRWA position read. The attempt is denied with
// the read's own error and leaves the store unchanged.
func TestQualSP250OrderedBatchReadFaultsDeny(t *testing.T) {
	for _, tc := range []struct {
		name      string
		account   func(*routeOperationTestFixture) []byte
		key       []byte
		destShard uint32
	}{
		{"G19.H-fungible-read/source-ft-leg", func(f *routeOperationTestFixture) []byte { return f.source }, sp247Key(sp247Ord, 0), 2},
		{"G19.H-destination-read/regulated-item", func(f *routeOperationTestFixture) []byte { return f.destination }, sp247Key(sp247Reg, 1), 1},
	} {
		// The faulted case and its healthy control share one seed; only the
		// injected fault differs. Balances are the native token leaves and
		// EGLD balance of both accounts, read back through sp247AssertBalances.
		for _, fault := range []bool{false, true} {
			name := tc.name
			if !fault {
				name += "-healthy-control"
			}
			t.Run(name, func(t *testing.T) {
				f := sp247Fixture(t, 1, tc.destShard, 1)
				h := sp247NewHost(t, f)
				if tc.destShard != 1 {
					sp247PrepareFunding(t, f, h)
				}
				x := qualSP250PrepareFault(t, f.store.AccountsAdapter.(*state.AccountsDB), f.store.backing, tc.account(f), tc.key)
				if !fault {
					out, op, err := qualSP250BatchRun(t, f, f.store, h, false)
					require.NoError(t, err)
					require.Nil(t, op.guard.first)
					require.NotNil(t, out)
					sp247AssertBalances(t, f, f.source, 90, 90, 95)
					if tc.destShard == 1 {
						sp247AssertBalances(t, f, f.destination, 30, 30, 25)
					} else {
						sp247AssertBalances(t, f, f.destination, 20, 20, 20)
					}
					return
				}
				x.inject(t)
				root := sp247Root(t, f.store)
				out, op, err := qualSP250BatchRun(t, f, f.store, h, false)
				require.ErrorIs(t, err, trie.ErrInvalidNode)
				require.EqualError(t, err, qualSP250ReadError(tc.key))
				require.EqualError(t, op.guard.first, qualSP250ReadError(tc.key))
				require.Nil(t, out)
				require.Equal(t, root, sp247Root(t, f.store))
				require.Zero(t, f.store.JournalLen())
				require.Zero(t, h.finishes)
				qualSP250StillFaulted(t, f.store, tc.account(f), tc.key)
				x.restore(t)
				sp247AssertBalances(t, f, f.source, 100, 100, 100)
				sp247AssertBalances(t, f, f.destination, 20, 20, 20)
			})
		}
	}
}

// qualSP250OnceStore fails exactly one read of key in address's account with a
// non-database error, then reads normally. It reproduces the retained G20.H
// failure: only the native receiver's compact-metadata read sees the error.
type qualSP250OnceStore struct {
	*qualNativeStore
	address, key []byte
	failure      error
	hits         int
}
type qualSP250OnceUser struct {
	vmcommon.UserAccountHandler
	s *qualSP250OnceStore
}
type qualSP250OnceData struct {
	vmcommon.AccountDataHandler
	s *qualSP250OnceStore
}

func (s *qualSP250OnceStore) wrap(a vmcommon.AccountHandler, e error) (vmcommon.AccountHandler, error) {
	if u, ok := a.(vmcommon.UserAccountHandler); e == nil && ok && bytes.Equal(u.AddressBytes(), s.address) {
		return &qualSP250OnceUser{u, s}, nil
	}
	return a, e
}
func (s *qualSP250OnceStore) LoadAccount(a []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(s.qualNativeStore.LoadAccount(a))
}
func (s *qualSP250OnceStore) GetExistingAccount(a []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(s.qualNativeStore.GetExistingAccount(a))
}
func (s *qualSP250OnceStore) SaveAccount(a vmcommon.AccountHandler) error {
	if u, ok := a.(*qualSP250OnceUser); ok {
		a = u.UserAccountHandler
	}
	return s.qualNativeStore.SaveAccount(a)
}
func (u *qualSP250OnceUser) AccountDataHandler() vmcommon.AccountDataHandler {
	return &qualSP250OnceData{u.UserAccountHandler.AccountDataHandler(), u.s}
}
func (d *qualSP250OnceData) RetrieveValue(k []byte) ([]byte, uint32, error) {
	if d.s.hits == 0 && bytes.Equal(k, d.s.key) {
		d.s.hits++
		return nil, 0, d.s.failure
	}
	return d.AccountDataHandler.RetrieveValue(k)
}

// qualSP250CompactDelivery rewrites the fixture delivery of the regulated item
// leg into the native compact form (quantity bytes instead of marshalled
// token data), which makes the native receiver load the item's metadata from
// the system account. The fixture's canonical transport stays a premise.
func qualSP250CompactDelivery(t *testing.T, h *sp247Host, dest *routeOperationTestFixture) {
	t.Helper()
	function, args, err := parsers.NewCallArgsParser().ParseData(string(h.delivery.payload))
	require.NoError(t, err)
	found := 0
	for i := 1; i+2 < len(args); i += 3 {
		if bytes.Equal(args[i], sp247Reg) && bytes.Equal(args[i+1], []byte{1}) {
			require.Greater(t, len(args[i+2]), vmcommon.MaxLengthForValueToOptTransfer)
			args[i+2] = []byte{10}
			found++
		}
	}
	require.Equal(t, 1, found)
	parts := []string{function}
	for _, arg := range args {
		parts = append(parts, hex.EncodeToString(arg))
	}
	h.delivery.payload = []byte(strings.Join(parts, "@"))
	_, check, err := parsers.NewCallArgsParser().ParseData(string(h.delivery.payload))
	require.NoError(t, err)
	require.Equal(t, args, check)
	dest.input.Arguments = check
}

// G20.H nft-metadata-read on the regulated ordered batch's destination half.
// The compact delivery makes the native receiver read the item's metadata
// from the system account (the call upstream discards). With a healthy read
// the batch settles; when that one read fails the receipt is denied with the
// read's own error, before verification, without any outcome or state change.
func TestQualSP250CompactReceiptMetadataReadFaultDenies(t *testing.T) {
	for _, fault := range []bool{false, true} {
		name := "healthy-control"
		if fault {
			name = "G20.H-nft-metadata-read"
		}
		t.Run(name, func(t *testing.T) {
			src := sp247Fixture(t, 1, 2, 1)
			sh := sp247NewHost(t, src)
			sp247PrepareFunding(t, src, sh)
			_, err := sp247Run(t, src, src.store, sh, false, nil)
			require.NoError(t, err)
			dst := sp247Fixture(t, 1, 2, 2)
			dst.args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(nativeBuiltins.SaveToSystemAccountFlag, nativeBuiltins.SendAlwaysFlag,
				nativeBuiltins.ESDTNFTImprovementV1Flag, nativeBuiltins.EGLDInESDTMultiTransferFlag, nativeBuiltins.CheckTransferFlag,
				nativeBuiltins.CheckCorrectTokenIDForTransferRoleFlag, nativeBuiltins.DynamicEsdtFlag)
			h := sp247Incoming(t, sh, dst)
			qualSP250CompactDelivery(t, h, dst)
			failure := errors.New("fixture non-database system-account read failure")
			store := &qualSP250OnceStore{qualNativeStore: dst.store, address: core.SystemAccountAddress, key: sp247Key(sp247Reg, 1), failure: failure}
			if !fault {
				store.hits = 1
			}
			root := sp247Root(t, dst.store)
			out, op, err := qualSP250BatchRun(t, dst, store, h, true)
			if !fault {
				require.NoError(t, err)
				require.True(t, batchOneOutcome(out))
				require.Equal(t, batchSettled, h.published)
				sp247AssertBalances(t, dst, dst.destination, 30, 30, 25)
				return
			}
			require.Same(t, failure, err)
			require.Same(t, failure, op.guard.first)
			require.Equal(t, 1, store.hits)
			require.Nil(t, out)
			require.Zero(t, h.publishes)
			require.Empty(t, h.published)
			require.Equal(t, root, sp247Root(t, dst.store))
			require.Zero(t, dst.store.JournalLen())
			sp247AssertBalances(t, dst, dst.destination, 20, 20, 20)
		})
	}
}

// Upstream records measured at 5123176d1f by TestQualSP250OrdinaryNativeReadBlur
// (SHA-256 of the record string); the candidate reproduces them there.
var qualSP250UpstreamOrdinaryRecords = map[string]string{
	"fungible-read":          "8f132a57e1d4e0ecac3c1660935625fc61c644ff9a8e8983f75fffb118eade0f",
	"destination-read":       "fd5f7d1af33e242131cbb7b79468c162b3bcc693c0d54732e7e26faca2e4381b",
	"nft-metadata-read":      "e7521e62105fbb2fb4a63092312bb6847163444da5d8eef7aa4471383dc06c33",
	"nft-metadata-read-once": "7bfb16e82cffd919e28314b2a3e0aea6f13cdcb301c248157148007f868365ee",
}

// The same ordinary cases through the candidate's DRWA built-in admission
// (no token regulated) over this package's real store: the ordinary token
// keeps upstream's exact record, including upstream's blurred results.
func TestQualSP250OrdinaryReadsUnderAdmission(t *testing.T) {
	local, peer, remote := bytes.Repeat([]byte{1}, 32), append(bytes.Repeat([]byte{3}, 31), 1), append(bytes.Repeat([]byte{4}, 31), 2)
	ft, sft := []byte("ORDI-abcdef"), []byte("ITEM-abcdef")
	metadata := func() *esdt.MetaData {
		return &esdt.MetaData{Nonce: 1, Name: []byte("ordinary metadata"), URIs: [][]byte{[]byte("ordinary uri")}}
	}
	world := func(t *testing.T, dynamic bool) *qualNativeStore {
		s := qualContainmentStore(t)
		for i, address := range [][]byte{local, peer, core.SystemAccountAddress} {
			account, err := s.LoadAccount(address)
			require.NoError(t, err)
			user := account.(state.UserAccountHandler)
			value := []int64{100, 20, 120}[i]
			if i < 2 {
				raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(value)})
				require.NoError(t, err)
				require.NoError(t, user.SaveKeyValue(qualSP250ESDTKey(ft, 0), raw))
			}
			raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&esdt.ESDigitalToken{Type: uint32(core.SemiFungible), Value: big.NewInt(value), TokenMetaData: metadata()})
			require.NoError(t, err)
			require.NoError(t, user.SaveKeyValue(qualSP250ESDTKey(sft, 1), raw))
			require.NoError(t, user.SaveKeyValue([]byte("sp250/sibling"), []byte{1}))
			require.NoError(t, s.SaveAccount(account))
		}
		_, err := s.Commit()
		require.NoError(t, err)
		return s
	}
	args := func(t *testing.T, accounts vmcommon.AccountsAdapter, dynamic bool) nativeBuiltins.ArgsCreateBuiltInFunctionContainer {
		coordinator, err := sharding.NewMultiShardCoordinator(3, 1)
		require.NoError(t, err)
		a := routeBuiltinArgs(accounts, coordinator, local)
		flags := []core.EnableEpochFlag{nativeBuiltins.SaveToSystemAccountFlag, nativeBuiltins.SendAlwaysFlag,
			nativeBuiltins.ESDTNFTImprovementV1Flag, nativeBuiltins.CheckTransferFlag, nativeBuiltins.CheckCorrectTokenIDForTransferRoleFlag}
		if dynamic {
			flags = append(flags, nativeBuiltins.DynamicEsdtFlag)
		}
		a.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(flags...)
		return a
	}
	admitted := func(t *testing.T, a nativeBuiltins.ArgsCreateBuiltInFunctionContainer, input *vmcommon.ContractCallInput) vmcommon.BuiltinFunction {
		creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(a)
		require.NoError(t, err)
		require.NoError(t, creator.CreateBuiltInFunctionContainer())
		require.NoError(t, creator.SetPayableHandler(&routeOperationTestPayable{}))
		fn, err := creator.BuiltInFunctionContainer().Get(input.Function)
		require.NoError(t, err)
		classifier := &qualSP225Classifier{regulated: map[string]bool{}}
		require.NoError(t, NewBuiltInAdmission(classifier).AdmitBuiltIn(fn, input))
		require.NotEmpty(t, classifier.asked)
		return fn
	}
	record := func(t *testing.T, s *qualNativeStore, output *vmcommon.VMOutput, err error, saved vmcommon.UserAccountHandler, address, key []byte) string {
		encoded, e := json.Marshal(output)
		require.NoError(t, e)
		saveErr := error(nil)
		if err == nil && saved != nil {
			saveErr = s.SaveAccount(saved)
		}
		after := "unread"
		account, e := s.GetExistingAccount(address)
		if e != nil {
			after = "load: " + e.Error()
		} else if raw, _, e := account.(vmcommon.UserAccountHandler).AccountDataHandler().RetrieveValue(key); e != nil {
			after = "read: " + e.Error()
		} else {
			after = hex.EncodeToString(raw)
		}
		return fmt.Sprintf("err=%v|output=%s|save=%v|after=%s", err, encoded, saveErr, after)
	}
	user := func(t *testing.T, s *qualNativeStore, address []byte) vmcommon.UserAccountHandler {
		account, err := s.LoadAccount(address)
		require.NoError(t, err)
		return account.(vmcommon.UserAccountHandler)
	}
	receive := func(arg []byte) *vmcommon.ContractCallInput {
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: remote, CallValue: big.NewInt(0), GasProvided: 20000,
			Arguments: [][]byte{sft, {1}, {10}, arg}}, RecipientAddr: peer, Function: core.BuiltInFunctionESDTNFTTransfer}
	}
	for name, run := range map[string]func(t *testing.T) string{
		"fungible-read": func(t *testing.T) string {
			s := world(t, false)
			qualSP250ReadFault(t, s.AccountsAdapter.(*state.AccountsDB), s.backing, local, qualSP250ESDTKey(ft, 0))
			input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: local, CallValue: big.NewInt(0), GasProvided: 20000,
				Arguments: [][]byte{ft, {10}}}, RecipientAddr: peer, Function: core.BuiltInFunctionESDTTransfer}
			fn := admitted(t, args(t, s, false), input)
			receiver := user(t, s, peer)
			output, err := fn.ProcessBuiltinFunction(user(t, s, local), receiver, input)
			return record(t, s, output, err, receiver, peer, qualSP250ESDTKey(ft, 0))
		},
		"destination-read": func(t *testing.T) string {
			s := world(t, false)
			qualSP250ReadFault(t, s.AccountsAdapter.(*state.AccountsDB), s.backing, peer, qualSP250ESDTKey(sft, 1))
			payload, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&esdt.ESDigitalToken{Type: uint32(core.SemiFungible), Value: big.NewInt(10), TokenMetaData: metadata()})
			require.NoError(t, err)
			input := receive(payload)
			fn := admitted(t, args(t, s, false), input)
			receiver := user(t, s, peer)
			output, err := fn.ProcessBuiltinFunction(nil, receiver, input)
			return record(t, s, output, err, receiver, peer, qualSP250ESDTKey(sft, 1))
		},
		"nft-metadata-read": func(t *testing.T) string {
			s := world(t, true)
			qualSP250ReadFault(t, s.AccountsAdapter.(*state.AccountsDB), s.backing, core.SystemAccountAddress, qualSP250ESDTKey(sft, 1))
			input := receive([]byte{0})
			fn := admitted(t, args(t, s, true), input)
			receiver := user(t, s, peer)
			output, err := fn.ProcessBuiltinFunction(nil, receiver, input)
			return record(t, s, output, err, receiver, peer, qualSP250ESDTKey(sft, 1))
		},
		"nft-metadata-read-once": func(t *testing.T) string {
			s := world(t, true)
			once := &qualSP250OnceStore{qualNativeStore: s, address: core.SystemAccountAddress, key: qualSP250ESDTKey(sft, 1),
				failure: errors.New("ordinary non-database read failure")}
			input := receive([]byte{0})
			fn := admitted(t, args(t, once, true), input)
			receiver := user(t, s, peer)
			output, err := fn.ProcessBuiltinFunction(nil, receiver, input)
			require.Equal(t, 1, once.hits)
			return record(t, s, output, err, receiver, peer, qualSP250ESDTKey(sft, 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := run(t)
			sum := sha256.Sum256([]byte(got))
			t.Logf("SP250_ORDINARY_READ %s %s %s", name, hex.EncodeToString(sum[:]), got)
			require.Equal(t, qualSP250UpstreamOrdinaryRecords[name], hex.EncodeToString(sum[:]))
		})
	}
}

// R02.H balance-read. No DRWA path of this row calls the affected System-SC
// reader (vmContext.GetBalance and getPersistedBalance in
// vm/systemSmartContracts/eei.go, which read zero on an account read error):
// the row's value routes run as shard built-ins, whose persisted account and
// balance come from the guarded native account load. An unreadable holder
// account there denies with the read's own error, never a zero balance.
func TestQualSP250DirectHolderAccountReadFaultDenies(t *testing.T) {
	for _, side := range []string{"source", "destination"} {
		t.Run(side, func(t *testing.T) {
			f := directRouteWorld(t)
			w := f.w
			holder := f.tx.SndAddr
			if side == "destination" {
				holder = f.tx.RcvAddr
			}
			_, err := w.db.Commit()
			require.NoError(t, err)
			root, err := w.db.RootHash()
			require.NoError(t, err)
			root = bytes.Clone(root)
			main, err := w.db.GetTrie(root)
			require.NoError(t, err)
			proof, _, err := main.GetProof(holder)
			require.NoError(t, err)
			require.GreaterOrEqual(t, len(proof), 2)
			leaf := proof[len(proof)-1]
			hash := blake2b.NewBlake2b().Compute(string(leaf))
			backing := w.setup.x.f.store.backing
			stored, err := backing.Get(hash)
			require.NoError(t, err)
			require.Equal(t, leaf, stored)
			require.NoError(t, backing.Put(hash, []byte{0xEE}))
			// Drop the live trie's resolved nodes so the next account load reads the store.
			require.NoError(t, w.db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
			qualSP250RouteDenied(t, f, holder, 12, 0)
		})
	}
}

// qualSP250CountStore passes every read and write through to the real store
// and counts, for one key of one account, the native reads, the read that
// first failed, the writes of that key and all account saves.
type qualSP250CountStore struct {
	*qualNativeStore
	address, key                      []byte
	reads, failedAt, keyWrites, saves int
	first                             error
}
type qualSP250CountUser struct {
	vmcommon.UserAccountHandler
	s *qualSP250CountStore
}
type qualSP250CountData struct {
	vmcommon.AccountDataHandler
	s *qualSP250CountStore
}

func (s *qualSP250CountStore) wrap(a vmcommon.AccountHandler, e error) (vmcommon.AccountHandler, error) {
	if u, ok := a.(vmcommon.UserAccountHandler); e == nil && ok && bytes.Equal(u.AddressBytes(), s.address) {
		return &qualSP250CountUser{u, s}, nil
	}
	return a, e
}
func (s *qualSP250CountStore) LoadAccount(a []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(s.qualNativeStore.LoadAccount(a))
}
func (s *qualSP250CountStore) GetExistingAccount(a []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(s.qualNativeStore.GetExistingAccount(a))
}
func (s *qualSP250CountStore) SaveAccount(a vmcommon.AccountHandler) error {
	s.saves++
	if u, ok := a.(*qualSP250CountUser); ok {
		a = u.UserAccountHandler
	}
	return s.qualNativeStore.SaveAccount(a)
}
func (u *qualSP250CountUser) AccountDataHandler() vmcommon.AccountDataHandler {
	return &qualSP250CountData{u.UserAccountHandler.AccountDataHandler(), u.s}
}
func (d *qualSP250CountData) RetrieveValue(k []byte) ([]byte, uint32, error) {
	v, depth, err := d.AccountDataHandler.RetrieveValue(k)
	if bytes.Equal(k, d.s.key) {
		d.s.reads++
		if err != nil && d.s.first == nil {
			d.s.first, d.s.failedAt = err, d.s.reads
		}
	}
	return v, depth, err
}
func (d *qualSP250CountData) SaveKeyValue(k, v []byte) error {
	if bytes.Equal(k, d.s.key) {
		d.s.keyWrites++
	}
	return d.AccountDataHandler.SaveKeyValue(k, v)
}

// qualSP250ReceiveHost is the fixture destination host; it also records the
// original error the receive path hands to the failure disposition.
type qualSP250ReceiveHost struct {
	*sp247Host
	original     error
	dispositions int
}

func (h *qualSP250ReceiveHost) FailureGas(d orderedBatchDelivery, e error) (uint64, error) {
	h.dispositions++
	h.original = e
	return h.sp247Host.FailureGas(d, e)
}

// qualSP250ReceiveRun is sp247Run's receive half with access to the actual
// single-use native operation.
func qualSP250ReceiveRun(t *testing.T, f *routeOperationTestFixture, s state.AccountsAdapter, h orderedBatchDestinationHost) (*vmcommon.VMOutput, *routeNativeOperation, error) {
	t.Helper()
	b, e := NewRollbackContainment(s)
	require.NoError(t, e)
	c := sp247Codec(t, s)
	f.args.Accounts = s
	o := f.operation(t)
	var output *vmcommon.VMOutput
	e = b.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		var err error
		output, err = o.receiveOrderedBatch(op, b, c, h, f.input, []byte("fixture canonical proof"), f.resolve, 8, 32)
		if err != nil || output == nil {
			return nil, err
		}
		return []*vmcommon.VMOutput{output}, nil
	})
	if e != nil {
		return nil, o, e
	}
	_, outputs, e := b.Commit()
	require.NoError(t, e)
	if len(outputs) > 0 {
		return outputs[0], o, nil
	}
	return nil, o, nil
}

// G19.H read-destination on the detached receive path (receiveOrderedBatch):
// the native receiver's read of the destination's own FT or regulated item
// leaf is the first consumer of the failing read. The guard retains the exact
// read error at the first and only read of that key; the receive path hands
// that exact error to the failure disposition, which keeps an unknown failure
// pending (the fixture host answers sp247Unavailable), so nothing is written,
// published or refunded and the root and journal are unchanged. The healthy
// control runs on the identical seed; only the injected fault differs.
func TestQualSP250ReceiveDestinationReadFaultsDeny(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  []byte
	}{
		{"G19.H-read-destination/receive-ft-leg", sp247Key(sp247Ord, 0)},
		{"G19.H-read-destination/receive-regulated-item", sp247Key(sp247Reg, 1)},
	} {
		for _, fault := range []bool{false, true} {
			name := tc.name
			if !fault {
				name += "-healthy-control"
			}
			t.Run(name, func(t *testing.T) {
				src := sp247Fixture(t, 1, 2, 1)
				sh := sp247NewHost(t, src)
				sp247PrepareFunding(t, src, sh)
				_, err := sp247Run(t, src, src.store, sh, false, nil)
				require.NoError(t, err)
				dst := sp247Fixture(t, 1, 2, 2)
				x := qualSP250PrepareFault(t, dst.store.AccountsAdapter.(*state.AccountsDB), dst.store.backing, dst.destination, tc.key)
				h := &qualSP250ReceiveHost{sp247Host: sp247Incoming(t, sh, dst)}
				count := &qualSP250CountStore{qualNativeStore: dst.store, address: dst.destination, key: tc.key}
				if fault {
					x.inject(t)
				}
				root := sp247Root(t, dst.store)
				out, op, err := qualSP250ReceiveRun(t, dst, count, h)
				if !fault {
					require.NoError(t, err)
					require.Nil(t, op.guard.first)
					require.True(t, batchOneOutcome(out))
					require.Equal(t, batchSettled, h.published)
					require.Equal(t, 1, h.publishes)
					require.Zero(t, h.dispositions)
					require.Equal(t, 1, count.reads)
					require.Zero(t, count.failedAt)
					require.Nil(t, count.first)
					require.Equal(t, 1, count.keyWrites)
					require.Equal(t, 1, count.saves)
					require.NotEqual(t, root, sp247Root(t, dst.store))
					sp247AssertBalances(t, dst, dst.destination, 30, 30, 25)
					return
				}
				want := qualSP250ReadError(tc.key)
				// Immediately after the refusal: no write, unchanged root and journal.
				require.Equal(t, root, sp247Root(t, dst.store))
				require.Zero(t, dst.store.JournalLen())
				require.Zero(t, count.saves)
				require.Zero(t, count.keyWrites)
				// The exact retained read error, observed first and only once.
				require.Equal(t, 1, count.reads)
				require.Equal(t, 1, count.failedAt)
				require.EqualError(t, count.first, want)
				require.ErrorIs(t, op.guard.first, trie.ErrInvalidNode)
				require.EqualError(t, op.guard.first, want)
				require.Equal(t, 1, h.dispositions)
				require.ErrorIs(t, h.original, trie.ErrInvalidNode)
				require.EqualError(t, h.original, want)
				// The disposition keeps the unknown failure pending.
				require.ErrorIs(t, err, sp247Unavailable)
				require.EqualError(t, err, sp247Unavailable.Error())
				require.Nil(t, out)
				require.Zero(t, h.publishes)
				require.Empty(t, h.published)
				qualSP250StillFaulted(t, dst.store, dst.destination, tc.key)
				x.restore(t)
				sp247AssertBalances(t, dst, dst.destination, 20, 20, 20)
			})
		}
	}
}
