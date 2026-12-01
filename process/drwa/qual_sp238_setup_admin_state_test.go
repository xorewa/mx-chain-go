package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-38: the metachain half of the setup seal's token-admin precondition
// (Part A L2480-2487, L2497, L2652-2661). The expected values are written
// here from the clause and the two experimental byte forms, independently of
// the product's encoders.

type sp238AdminReader struct {
	record vm.DRWATokenAdminRecord
	err    error
}

func (r *sp238AdminReader) IsInterfaceNil() bool { return r == nil }
func (r *sp238AdminReader) TokenAdminRecord([]byte) (vm.DRWATokenAdminRecord, error) {
	return r.record, r.err
}

type sp238ShardEvidence struct {
	refuse map[uint32]error
	asked  []uint32
	hashes [][]byte
}

func (e *sp238ShardEvidence) IsInterfaceNil() bool { return e == nil }
func (e *sp238ShardEvidence) VerifyShardAdminState(_ []byte, _ uint64, _ []byte, shard uint32, expected []byte) error {
	e.asked, e.hashes = append(e.asked, shard), append(e.hashes, expected)
	return e.refuse[shard]
}

type sp238AdminWorld struct {
	t        *testing.T
	store    state.AccountsAdapter
	reader   *sp238AdminReader
	evidence *sp238ShardEvidence
	open     uint64
	openRoot []byte
	openErr  error
	verifier *SetupAdminState
	token    []byte
	epoch    uint64
	hash     []byte
}

var (
	sp238AdminOrigin = bytes.Repeat([]byte{7}, 32)
	sp238AdminHolder = bytes.Repeat([]byte{9}, 32)
)

// sp238AdminBindings is the role bindings form, written from its definition.
func sp238AdminBindings(entries map[string][][]byte, order ...string) []byte {
	var list [][]byte
	for _, role := range order {
		list = append(list, qualRecordFrame([]byte(role), qualRecordFrame(entries[role]...)))
	}
	return qualRecordFrame([]byte("DRWA/TOKEN_ADMIN_ROLE_BINDINGS/experimental1"), qualRecordFrame(list...))
}

// sp238AdminHash is the expected-state hash, written from its definition.
func sp238AdminHash(token []byte, epoch uint64, owner []byte, tokenType string, flags, bindings []byte, shards uint32) []byte {
	return sp226Hash(qualRecordFrame([]byte("DRWA/TOKEN_ADMIN_STATE/experimental1"), token, binary.BigEndian.AppendUint64(nil, epoch), owner,
		[]byte(tokenType), []byte("TERMINAL_SAFE_V1"), flags, bindings, binary.BigEndian.AppendUint32(nil, shards)))
}

func sp238AdminWorldNew(t *testing.T, change func(record *vm.DRWATokenAdminRecord, body *cebBody)) *sp238AdminWorld {
	t.Helper()
	w := &sp238AdminWorld{t: t, store: qualRegistrationStore(t, 0), token: []byte("TOKEN-abcdef"), epoch: 1, openRoot: bytes.Clone(common.EmptyTrieHash), evidence: &sp238ShardEvidence{}}
	manager := ReservedManagerAddress()
	sp238Put(t, w.store, []byte(reservedManagerKey), manager)
	// The complete matching state: the origin holds the two supply roles, a
	// second approved account holds the property role.
	bindings := sp238AdminBindings(map[string][][]byte{
		core.ESDTRoleLocalBurn: {sp238AdminOrigin}, core.ESDTRoleLocalMint: {sp238AdminOrigin}, core.ESDTRoleNFTAddQuantity: {sp238AdminOrigin},
		core.ESDTRoleSetNewURI: {sp238AdminHolder, bytes.Repeat([]byte{10}, 32)}},
		core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint, core.ESDTRoleNFTAddQuantity, core.ESDTRoleSetNewURI)
	record := vm.DRWATokenAdminRecord{Owner: manager, TokenType: []byte(core.FungibleESDT), CanAddSpecialRoles: true,
		Roles: []vm.DRWATokenRoleHolder{
			{Address: bytes.Repeat([]byte{10}, 32), Roles: [][]byte{[]byte(core.ESDTRoleSetNewURI)}},
			{Address: sp238AdminOrigin, Roles: [][]byte{[]byte(core.ESDTRoleLocalMint), []byte(core.ESDTRoleNFTAddQuantity), []byte(core.ESDTRoleLocalBurn)}},
			{Address: sp238AdminHolder, Roles: [][]byte{[]byte(core.ESDTRoleSetNewURI)}}}}
	flags := []byte{0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0}
	ceb := sp238NewCEB(t, string(w.token), w.epoch, "preserve-and-close", func(b *cebBody) {
		b.supplyOrigin = sp238AdminOrigin
		b.tokenType = uint32(core.Fungible)
		b.tokenAdminRoleBindings = bindings
		b.expectedTokenAdminStateHash = sp238AdminHash(w.token, w.epoch, manager, core.FungibleESDT, flags, bindings, 3)
		if change != nil {
			change(&record, b)
		}
	})
	w.hash = ceb.hash
	sp238Put(t, w.store, append([]byte(currentLocalPointerPrefix), qualRecordFrame(w.token)...), qualRecordFrame(binary.BigEndian.AppendUint64(nil, w.epoch), w.hash))
	sp238Put(t, w.store, append([]byte(currentLocalBodyPrefix), qualRecordFrame(w.token, binary.BigEndian.AppendUint64(nil, w.epoch))...), ceb.raw)
	w.reader = &sp238AdminReader{record: record}
	var err error
	w.verifier, err = NewSetupAdminState(ArgsSetupAdminState{Accounts: w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 1 << 16, Shards: 3, Reader: w.reader, Evidence: w.evidence,
		OpenEffects: func([]byte) (uint64, []byte, error) { return w.open, w.openRoot, w.openErr }})
	require.NoError(t, err)
	return w
}

func TestQualSP238SetupAdminStateOfTheMetachainMatchesItsCEB(t *testing.T) {
	w := sp238AdminWorldNew(t, nil)
	root, err := w.store.RootHash()
	require.NoError(t, err)
	journal := w.store.JournalLen()
	require.NoError(t, w.verifier.VerifySetupAdminState(w.token, w.epoch, w.hash))
	// Every execution shard was asked, each for the CEB's expected hash.
	require.Equal(t, []uint32{0, 1, 2}, w.evidence.asked)
	flags := []byte{0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0}
	bindings := qualA38Split(sp238Stored(t, w))[16]
	for _, expected := range w.evidence.hashes {
		require.Equal(t, sp238AdminHash(w.token, w.epoch, ReservedManagerAddress(), core.FungibleESDT, flags, bindings, 3), expected)
	}
	// It read only.
	after, err := w.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.store.JournalLen())
	require.False(t, w.verifier.IsInterfaceNil())
	require.True(t, (*SetupAdminState)(nil).IsInterfaceNil())
	require.ErrorIs(t, (*SetupAdminState)(nil).VerifySetupAdminState(w.token, w.epoch, w.hash), ErrSetupAdminState)
}

func TestQualSP238SetupAdminStateRefusals(t *testing.T) {
	read := errors.New("read failure")
	origin, holder, other := sp238AdminOrigin, sp238AdminHolder, bytes.Repeat([]byte{11}, 32)
	contract := append(make([]byte, 8), bytes.Repeat([]byte{5}, 24)...)
	rebind := func(b *cebBody, record *vm.DRWATokenAdminRecord, entries map[string][][]byte, order ...string) {
		b.tokenAdminRoleBindings = sp238AdminBindings(entries, order...)
		b.expectedTokenAdminStateHash = sp238AdminHash([]byte("TOKEN-abcdef"), 1, record.Owner, string(record.TokenType),
			tokenAdminFlags(*record), b.tokenAdminRoleBindings, 3)
	}
	cases := map[string]func(record *vm.DRWATokenAdminRecord, b *cebBody){
		"the base owner is not the reserved manager": func(r *vm.DRWATokenAdminRecord, _ *cebBody) { r.Owner = other },
		"a property outside the expected state":      func(r *vm.DRWATokenAdminRecord, _ *cebBody) { r.CanFreeze = true },
		"the token is paused":                        func(r *vm.DRWATokenAdminRecord, _ *cebBody) { r.IsPaused = true },
		"another token type":                         func(r *vm.DRWATokenAdminRecord, _ *cebBody) { r.TokenType = []byte(core.SemiFungibleESDT) },
		"a bound role is not assigned": func(r *vm.DRWATokenAdminRecord, _ *cebBody) {
			r.Roles = r.Roles[:2]
		},
		"a role is assigned that is not bound": func(r *vm.DRWATokenAdminRecord, _ *cebBody) {
			r.Roles = append(r.Roles, vm.DRWATokenRoleHolder{Address: other, Roles: [][]byte{[]byte(core.ESDTRoleSetNewURI)}})
		},
		"a bound holder holds one more role": func(r *vm.DRWATokenAdminRecord, _ *cebBody) {
			r.Roles[2].Roles = append(r.Roles[2].Roles, []byte(core.ESDTRoleModifyCreator))
		},
		"an assignment twice in the record": func(r *vm.DRWATokenAdminRecord, _ *cebBody) {
			r.Roles[2].Roles = append(r.Roles[2].Roles, []byte(core.ESDTRoleSetNewURI))
		},
		"the transfer role is assigned": func(r *vm.DRWATokenAdminRecord, _ *cebBody) {
			r.Roles = append(r.Roles, vm.DRWATokenRoleHolder{Address: holder, Roles: [][]byte{[]byte(core.ESDTRoleTransfer)}})
		},
		"the global burn role is assigned": func(r *vm.DRWATokenAdminRecord, _ *cebBody) {
			r.Roles = append(r.Roles, vm.DRWATokenRoleHolder{Address: holder, Roles: [][]byte{[]byte("ESDTRoleBurnForAll")}})
		},
		"a holder address of the wrong length": func(r *vm.DRWATokenAdminRecord, _ *cebBody) { r.Roles[0].Address = other[:31] },
		"the bindings bind the transfer role": func(r *vm.DRWATokenAdminRecord, b *cebBody) {
			r.Roles = []vm.DRWATokenRoleHolder{{Address: holder, Roles: [][]byte{[]byte(core.ESDTRoleTransfer)}}}
			rebind(b, r, map[string][][]byte{core.ESDTRoleTransfer: {holder}}, core.ESDTRoleTransfer)
		},
		"the bindings bind the global burn role": func(r *vm.DRWATokenAdminRecord, b *cebBody) {
			r.Roles = []vm.DRWATokenRoleHolder{{Address: holder, Roles: [][]byte{[]byte("ESDTRoleBurnForAll")}}}
			rebind(b, r, map[string][][]byte{"ESDTRoleBurnForAll": {holder}}, "ESDTRoleBurnForAll")
		},
		"a supply role bound to an account that is not the supply origin": func(r *vm.DRWATokenAdminRecord, b *cebBody) {
			r.Roles = []vm.DRWATokenRoleHolder{{Address: holder, Roles: [][]byte{[]byte(core.ESDTRoleLocalMint)}}}
			rebind(b, r, map[string][][]byte{core.ESDTRoleLocalMint: {holder}}, core.ESDTRoleLocalMint)
		},
		"a supply role bound to the origin and to another account": func(r *vm.DRWATokenAdminRecord, b *cebBody) {
			r.Roles = []vm.DRWATokenRoleHolder{{Address: origin, Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate)}},
				{Address: holder, Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate)}}}
			rebind(b, r, map[string][][]byte{core.ESDTRoleNFTCreate: {origin, holder}}, core.ESDTRoleNFTCreate)
		},
		"a role bound to a contract address": func(r *vm.DRWATokenAdminRecord, b *cebBody) {
			r.Roles = []vm.DRWATokenRoleHolder{{Address: contract, Roles: [][]byte{[]byte(core.ESDTRoleSetNewURI)}}}
			rebind(b, r, map[string][][]byte{core.ESDTRoleSetNewURI: {contract}}, core.ESDTRoleSetNewURI)
		},
		"bindings with roles out of order": func(r *vm.DRWATokenAdminRecord, b *cebBody) {
			rebind(b, r, map[string][][]byte{core.ESDTRoleLocalBurn: {origin}, core.ESDTRoleLocalMint: {origin}, core.ESDTRoleNFTAddQuantity: {origin},
				core.ESDTRoleSetNewURI: {holder, bytes.Repeat([]byte{10}, 32)}},
				core.ESDTRoleLocalMint, core.ESDTRoleLocalBurn, core.ESDTRoleNFTAddQuantity, core.ESDTRoleSetNewURI)
		},
		"bindings with a role twice": func(r *vm.DRWATokenAdminRecord, b *cebBody) {
			rebind(b, r, map[string][][]byte{core.ESDTRoleLocalMint: {origin}}, core.ESDTRoleLocalMint, core.ESDTRoleLocalMint)
		},
		"bindings with holders out of order": func(r *vm.DRWATokenAdminRecord, b *cebBody) {
			rebind(b, r, map[string][][]byte{core.ESDTRoleLocalBurn: {origin}, core.ESDTRoleLocalMint: {origin}, core.ESDTRoleNFTAddQuantity: {origin},
				core.ESDTRoleSetNewURI: {bytes.Repeat([]byte{10}, 32), holder}},
				core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint, core.ESDTRoleNFTAddQuantity, core.ESDTRoleSetNewURI)
		},
		"bindings with a holder twice": func(r *vm.DRWATokenAdminRecord, b *cebBody) {
			rebind(b, r, map[string][][]byte{core.ESDTRoleSetNewURI: {holder, holder}}, core.ESDTRoleSetNewURI)
		},
		"bindings with a short holder address": func(r *vm.DRWATokenAdminRecord, b *cebBody) {
			rebind(b, r, map[string][][]byte{core.ESDTRoleSetNewURI: {holder[:31]}}, core.ESDTRoleSetNewURI)
		},
		"bindings under another tag": func(_ *vm.DRWATokenAdminRecord, b *cebBody) {
			b.tokenAdminRoleBindings = qualRecordFrame([]byte("DRWA/TOKEN_ADMIN_ROLE_BINDINGS/v1"), qualA38Split(b.tokenAdminRoleBindings)[1])
		},
		"bindings that are no frame": func(_ *vm.DRWATokenAdminRecord, b *cebBody) { b.tokenAdminRoleBindings = []byte("role bindings") },
		"an expected hash of another state": func(_ *vm.DRWATokenAdminRecord, b *cebBody) {
			b.expectedTokenAdminStateHash = sp226Hash([]byte("admin state"))
		},
		"an expected hash for another shard count": func(r *vm.DRWATokenAdminRecord, b *cebBody) {
			b.expectedTokenAdminStateHash = sp238AdminHash([]byte("TOKEN-abcdef"), 1, r.Owner, core.FungibleESDT, tokenAdminFlags(*r), b.tokenAdminRoleBindings, 2)
		},
		"an expected hash for another epoch": func(r *vm.DRWATokenAdminRecord, b *cebBody) {
			b.expectedTokenAdminStateHash = sp238AdminHash([]byte("TOKEN-abcdef"), 2, r.Owner, core.FungibleESDT, tokenAdminFlags(*r), b.tokenAdminRoleBindings, 3)
		},
		"an expected hash for another token": func(r *vm.DRWATokenAdminRecord, b *cebBody) {
			b.expectedTokenAdminStateHash = sp238AdminHash([]byte("OTHER-abcdef"), 1, r.Owner, core.FungibleESDT, tokenAdminFlags(*r), b.tokenAdminRoleBindings, 3)
		},
	}
	for label, change := range cases {
		w := sp238AdminWorldNew(t, change)
		root, err := w.store.RootHash()
		require.NoError(t, err)
		journal := w.store.JournalLen()
		require.ErrorIs(t, w.verifier.VerifySetupAdminState(w.token, w.epoch, w.hash), ErrSetupAdminState, label)
		after, err := w.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after, label)
		require.Equal(t, journal, w.store.JournalLen(), label)
		require.Empty(t, w.evidence.asked, "%s: no shard is asked before the metachain's own facts hold", label)
	}

	// The node's state and the call.
	arrange := map[string]func(w *sp238AdminWorld) error{
		"an admin effect of the token is open": func(w *sp238AdminWorld) error {
			w.open = 1
			return w.verifier.VerifySetupAdminState(w.token, w.epoch, w.hash)
		},
		"zero count with no root": func(w *sp238AdminWorld) error {
			w.openRoot = nil
			return w.verifier.VerifySetupAdminState(w.token, w.epoch, w.hash)
		},
		"zero count with a nonempty root": func(w *sp238AdminWorld) error {
			w.openRoot = sp226Hash([]byte("nonempty"))
			return w.verifier.VerifySetupAdminState(w.token, w.epoch, w.hash)
		},
		"the accumulator cannot be read": func(w *sp238AdminWorld) error {
			w.openErr = read
			return w.verifier.VerifySetupAdminState(w.token, w.epoch, w.hash)
		},
		"the record cannot be read": func(w *sp238AdminWorld) error {
			w.reader.err = read
			return w.verifier.VerifySetupAdminState(w.token, w.epoch, w.hash)
		},
		"no reserved manager committed": func(w *sp238AdminWorld) error {
			sp238Put(t, w.store, []byte(reservedManagerKey), nil)
			return w.verifier.VerifySetupAdminState(w.token, w.epoch, w.hash)
		},
		"another CEB hash": func(w *sp238AdminWorld) error {
			return w.verifier.VerifySetupAdminState(w.token, w.epoch, sp226Hash([]byte("x")))
		},
		"a short CEB hash": func(w *sp238AdminWorld) error { return w.verifier.VerifySetupAdminState(w.token, w.epoch, w.hash[:31]) },
		"another epoch":    func(w *sp238AdminWorld) error { return w.verifier.VerifySetupAdminState(w.token, 2, w.hash) },
		"another token": func(w *sp238AdminWorld) error {
			return w.verifier.VerifySetupAdminState([]byte("OTHER-abcdef"), w.epoch, w.hash)
		},
		"no token": func(w *sp238AdminWorld) error { return w.verifier.VerifySetupAdminState(nil, w.epoch, w.hash) },
		"a body of another token under this token's key": func(w *sp238AdminWorld) error {
			foreign := sp238NewCEB(t, "OTHER-abcdef", 1, "preserve-and-close", nil)
			sp238Put(t, w.store, append([]byte(currentLocalBodyPrefix), qualRecordFrame(w.token, binary.BigEndian.AppendUint64(nil, 1))...), foreign.raw)
			sp238Put(t, w.store, append([]byte(currentLocalPointerPrefix), qualRecordFrame(w.token)...), qualRecordFrame(binary.BigEndian.AppendUint64(nil, 1), foreign.hash))
			return w.verifier.VerifySetupAdminState(w.token, w.epoch, foreign.hash)
		},
	}
	for label, run := range arrange {
		w := sp238AdminWorldNew(t, nil)
		require.ErrorIs(t, run(w), ErrSetupAdminState, label)
		require.Empty(t, w.evidence.asked, label)
	}

	// The shards: one shard without evidence refuses; without a source of
	// shard evidence every seal is refused.
	for shard := uint32(0); shard < 3; shard++ {
		w := sp238AdminWorldNew(t, nil)
		w.evidence.refuse = map[uint32]error{shard: read}
		err := w.verifier.VerifySetupAdminState(w.token, w.epoch, w.hash)
		require.ErrorIs(t, err, ErrSetupAdminState)
		require.ErrorIs(t, err, read)
	}
	w := sp238AdminWorldNew(t, nil)
	w.verifier.args.Evidence = nil
	require.ErrorIs(t, w.verifier.VerifySetupAdminState(w.token, w.epoch, w.hash), ErrSetupAdminState)

	// Construction.
	base := w.verifier.args
	for label, change := range map[string]func(a *ArgsSetupAdminState){
		"no reader":       func(a *ArgsSetupAdminState) { a.Reader = nil },
		"no accumulator":  func(a *ArgsSetupAdminState) { a.OpenEffects = nil },
		"no shards":       func(a *ArgsSetupAdminState) { a.Shards = 0 },
		"too many shards": func(a *ArgsSetupAdminState) { a.Shards = 256 },
		"no store":        func(a *ArgsSetupAdminState) { a.Accounts = nil },
		"no hasher":       func(a *ArgsSetupAdminState) { a.Hasher = nil },
	} {
		args := base
		change(&args)
		verifier, err := NewSetupAdminState(args)
		require.ErrorIs(t, err, ErrSetupAdminState, label)
		require.Nil(t, verifier, label)
	}
}

// sp238Stored is the CEB body the world's store holds for its token.
func sp238Stored(t *testing.T, w *sp238AdminWorld) []byte {
	t.Helper()
	account, err := w.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	body, _, err := account.(state.UserAccountHandler).RetrieveValue(
		append([]byte(currentLocalBodyPrefix), qualRecordFrame(w.token, binary.BigEndian.AppendUint64(nil, w.epoch))...))
	require.NoError(t, err)
	return body
}

// The two experimental forms have one encoding. The vectors were computed by
// a second implementation written from the forms' description
// (testdata/sp2_38_admin_state_vectors.py); the product decodes each role
// bindings vector to exactly its entries and derives exactly its state hash.
func TestQualSP238AdminStateFormsMatchTheSecondImplementation(t *testing.T) {
	raw, err := os.ReadFile("testdata/sp2_38_admin_state_vectors.json")
	require.NoError(t, err)
	var vectors []struct {
		Name, Token, Epoch, Manager, Flags string
		TokenType                          string `json:"token_type"`
		Shards                             uint32
		Entries                            []struct {
			Role    string
			Holders []string
		}
		Admissible   bool   `json:"admissible_profile"`
		RoleBindings string `json:"role_bindings"`
		StateHash    string `json:"state_hash"`
	}
	require.NoError(t, json.Unmarshal(raw, &vectors))
	require.Len(t, vectors, 5)
	admissible := 0
	var set, clear [12]bool
	for _, v := range vectors {
		// The manager-property bits of Part A L2279-2282: only
		// canAddSpecialRoles. A vector with other bits is marked
		// serialization-only by its author and by its name.
		if v.Admissible {
			admissible++
			require.Equal(t, "000000000000000001000000", v.Flags, v.Name)
		} else {
			require.Contains(t, v.Name, "SERIALIZATION ONLY", v.Name)
		}
		w := sp238AdminWorldNew(t, nil)
		w.verifier.args.Shards = v.Shards
		encoded, err := hex.DecodeString(v.RoleBindings)
		require.NoError(t, err, v.Name)
		bindings, err := w.verifier.codec.decodeRoleBindings(encoded)
		require.NoError(t, err, v.Name)
		require.Len(t, bindings, len(v.Entries), v.Name)
		for i, entry := range v.Entries {
			require.Equal(t, entry.Role, string(bindings[i].role), v.Name)
			require.Len(t, bindings[i].holders, len(entry.Holders), v.Name)
			for j, holder := range entry.Holders {
				require.Equal(t, holder, hex.EncodeToString(bindings[i].holders[j]), v.Name)
			}
		}
		epoch, err := strconv.ParseUint(v.Epoch, 10, 64)
		require.NoError(t, err)
		manager, err := hex.DecodeString(v.Manager)
		require.NoError(t, err)
		flags, err := hex.DecodeString(v.Flags)
		require.NoError(t, err)
		record := vm.DRWATokenAdminRecord{Owner: manager, TokenType: []byte(v.TokenType), Mintable: flags[0] == 1, Burnable: flags[1] == 1,
			CanPause: flags[2] == 1, CanFreeze: flags[3] == 1, CanWipe: flags[4] == 1, Upgradable: flags[5] == 1, CanChangeOwner: flags[6] == 1,
			IsPaused: flags[7] == 1, CanAddSpecialRoles: flags[8] == 1, NFTCreateStopped: flags[9] == 1, CanTransferNFTCreateRole: flags[10] == 1,
			CanCreateMultiShard: flags[11] == 1}
		require.Equal(t, flags, tokenAdminFlags(record), v.Name)
		for position, flag := range flags {
			set[position], clear[position] = set[position] || flag == 1, clear[position] || flag == 0
		}
		derived, err := w.verifier.stateHash([]byte(v.Token), epoch, record, encoded)
		require.NoError(t, err, v.Name)
		require.Equal(t, v.StateHash, hex.EncodeToString(derived), v.Name)
		// One byte of the bindings changed is another state.
		changed := bytes.Clone(encoded)
		changed[len(changed)-1] ^= 1
		other, err := w.verifier.stateHash([]byte(v.Token), epoch, record, changed)
		require.NoError(t, err)
		require.NotEqual(t, derived, other, v.Name)
	}
	require.Equal(t, 3, admissible)
	for position := range set {
		require.True(t, set[position] && clear[position], "flag position %d is not both set and clear across the vectors", position)
	}
	require.Equal(t, ReservedManagerAddress(), func() []byte { m, _ := hex.DecodeString(vectors[0].Manager); return m }(), "the vectors use the reserved manager")
}
