package drwa

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
)

// sp238TestClasses are TEST VALUES. The content of the list is the owner's
// (decision entry 55); no class name is in product code.
func sp238TestClasses() []config.DRWAActionClass {
	return []config.DRWAActionClass{{Name: "TEST_NETWORK_CLASS", SubjectKind: 4}, {Name: "TEST_ROOT_CLASS", SubjectKind: 3},
		{Name: "TEST_TOKEN_CLASS_A", SubjectKind: 1, TokenAffecting: true}, {Name: "TEST_TOKEN_CLASS_B", SubjectKind: 1, TokenAffecting: true}}
}

func sp238Minimum(classes []config.DRWAActionClass) *config.DRWAMinimumGenesis {
	return &config.DRWAMinimumGenesis{ProfileDigest: sha256.Sum256([]byte("fixture profile")), ReleaseDigest: sha256.Sum256([]byte("fixture release")),
		MaxEverTokens: 64, RegistryProofBytes: 1048576, ActionClasses: classes}
}

func sp238ClassGenesis(t *testing.T, classes []config.DRWAActionClass) (state.AccountsAdapter, error) {
	t.Helper()
	db := qualGenesisAccounts(t, false)
	input, limits := qualStageAData(t)
	stage, err := PrepareInitialProgrammeGenesis(db, input, limits, sp238Minimum(classes), &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 17)
	if err != nil {
		return db, err
	}
	boundary, err := NewRollbackContainment(db)
	require.NoError(t, err)
	return db, boundary.Execute(func() (*vmcommon.VMOutput, error) { return nil, stage() })
}

// The metachain genesis commits the configured class list once, and every
// consumer reads the same list back through the one reader, also after commit
// and on a reopened store. A genesis without a list commits none.
func TestQualSP238ActionClassesAreCommittedAtGenesisAndReadBack(t *testing.T) {
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	db, err := sp238ClassGenesis(t, sp238TestClasses())
	require.NoError(t, err)
	classes, err := CommittedActionClasses(db, m, h, 4096)
	require.NoError(t, err)
	require.Equal(t, sp238TestClasses(), classes)
	root, err := db.Commit()
	require.NoError(t, err)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	classes, err = CommittedActionClasses(db, m, h, 4096)
	require.NoError(t, err)
	require.Equal(t, sp238TestClasses(), classes)
	require.Equal(t, map[string]governedClassSubject{"TEST_NETWORK_CLASS": {kind: governedSubjectNetwork}, "TEST_ROOT_CLASS": {kind: governedSubjectRoot},
		"TEST_TOKEN_CLASS_A": {governedSubjectToken, true}, "TEST_TOKEN_CLASS_B": {governedSubjectToken, true}}, actionClassSubjects(classes))
	// The stored bytes, framed here independently of the product's codec.
	account, err := db.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	stored, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + "DRWA@param@actionClasses"))
	require.NoError(t, err)
	require.Equal(t, qualRecordFrame(qualRecordFrame([]byte("TEST_NETWORK_CLASS"), []byte{4}, []byte{0}), qualRecordFrame([]byte("TEST_ROOT_CLASS"), []byte{3}, []byte{0}),
		qualRecordFrame([]byte("TEST_TOKEN_CLASS_A"), []byte{1}, []byte{1}), qualRecordFrame([]byte("TEST_TOKEN_CLASS_B"), []byte{1}, []byte{1})), stored)

	// No list configured: genesis succeeds and commits none; the reader refuses.
	none, err := sp238ClassGenesis(t, nil)
	require.NoError(t, err)
	_, err = CommittedActionClasses(none, m, h, 4096)
	require.ErrorIs(t, err, ErrActionClasses)
	// Genesis without the minimum profile (the route Lane E's tests use).
	_, err = CommittedActionClasses(sp238Genesis(t), m, h, 4096)
	require.ErrorIs(t, err, ErrActionClasses)
}

// A list that is not valid is refused by genesis as a whole, before any write.
func TestQualSP238ActionClassListsRefusedAtGenesis(t *testing.T) {
	for label, classes := range map[string][]config.DRWAActionClass{
		"a class without a name":               {{Name: "", SubjectKind: 1, TokenAffecting: true}},
		"a subject kind that does not exist":   {{Name: "X", SubjectKind: 5}},
		"subject kind zero":                    {{Name: "X", SubjectKind: 0}},
		"a token class that affects no token":  {{Name: "X", SubjectKind: 1}},
		"a root class that affects a token":    {{Name: "X", SubjectKind: 3, TokenAffecting: true}},
		"a network class that affects a token": {{Name: "X", SubjectKind: 4, TokenAffecting: true}},
		"one class twice":                      {{Name: "X", SubjectKind: 3}, {Name: "X", SubjectKind: 3}},
		"classes out of order":                 {{Name: "Y", SubjectKind: 3}, {Name: "X", SubjectKind: 3}},
		"a name over the record bound":         {{Name: string(make([]byte, 5000)), SubjectKind: 3}},
	} {
		db, err := sp238ClassGenesis(t, classes)
		require.ErrorIs(t, err, ErrActionClasses, label)
		root, rootErr := db.RootHash()
		require.NoError(t, rootErr)
		empty, rootErr := qualGenesisAccounts(t, false).RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, empty, root, label)
		require.Zero(t, db.JournalLen(), label)
	}
}

// The reader refuses every stored value that is not the canonical encoding of
// a valid list, and every store it cannot read.
func TestQualSP238ActionClassReaderRefusals(t *testing.T) {
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	entry := func(name string, kind, flag []byte) []byte { return qualRecordFrame([]byte(name), kind, flag) }
	good := qualRecordFrame(entry("A", []byte{1}, []byte{1}), entry("B", []byte{3}, []byte{0}))
	for label, value := range map[string][]byte{
		"nothing":                nil,
		"no frame":               {0xff, 0xff},
		"entries out of order":   qualRecordFrame(entry("B", []byte{3}, []byte{0}), entry("A", []byte{1}, []byte{1})),
		"one entry twice":        qualRecordFrame(entry("A", []byte{1}, []byte{1}), entry("A", []byte{1}, []byte{1})),
		"an entry of two fields": qualRecordFrame(qualRecordFrame([]byte("A"), []byte{1})),
		"a two-byte kind":        qualRecordFrame(entry("A", []byte{0, 1}, []byte{1})),
		"a flag of two":          qualRecordFrame(entry("A", []byte{1}, []byte{2})),
		"a two-byte flag":        qualRecordFrame(entry("A", []byte{1}, []byte{1, 1})),
		"an invalid class":       qualRecordFrame(entry("A", []byte{1}, []byte{0})),
		"trailing bytes":         append(append([]byte{}, good...), 0x10, 0),
	} {
		store := qualRegistrationStore(t, 0)
		if value != nil {
			qualRecordPut(t, store, []byte(actionClassesKey), value)
		}
		_, err := CommittedActionClasses(store, m, h, 4096)
		require.ErrorIs(t, err, ErrActionClasses, label)
	}
	store := qualRegistrationStore(t, 0)
	qualRecordPut(t, store, []byte(actionClassesKey), good)
	classes, err := CommittedActionClasses(store, m, h, 4096)
	require.NoError(t, err)
	require.Equal(t, []config.DRWAActionClass{{Name: "A", SubjectKind: 1, TokenAffecting: true}, {Name: "B", SubjectKind: 3}}, classes)

	_, err = CommittedActionClasses(nil, m, h, 4096)
	require.ErrorIs(t, err, ErrActionClasses)
	_, err = CommittedActionClasses(store, m, h, 0)
	require.ErrorIs(t, err, ErrActionClasses)
	fault := errors.New("selected read fault")
	_, err = CommittedActionClasses(&stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) { return nil, fault }}, m, h, 4096)
	require.ErrorIs(t, err, fault)
	require.ErrorIs(t, err, ErrActionClasses)
	_, err = CommittedActionClasses(&stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
		return &stateMock.PeerAccountHandlerMock{}, nil
	}}, m, h, 4096)
	require.ErrorIs(t, err, ErrActionClasses)
	_, err = CommittedActionClasses(&stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
		return &stateMock.StateUserAccountHandlerStub{RetrieveValueCalled: func([]byte) ([]byte, uint32, error) { return nil, 0, fault }}, nil
	}}, m, h, 4096)
	require.ErrorIs(t, err, fault)
	_, err = encodeActionClasses(nil, sp238TestClasses())
	require.ErrorIs(t, err, ErrActionClasses)
	_, err = decodeActionClasses(nil, good)
	require.ErrorIs(t, err, ErrActionClasses)
}
