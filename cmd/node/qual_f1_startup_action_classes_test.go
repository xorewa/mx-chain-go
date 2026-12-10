package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	b "github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

const f1ProfilePrefix = `{"max_ever_regulated_tokens":64,"registry_proof_bytes":1048576`
const f1ClassList = `[{"Name":"TEST_NETWORK_CLASS","SubjectKind":4,"TokenAffecting":false},{"Name":"TEST_TOKEN_CLASS","SubjectKind":1,"TokenAffecting":true}]`

func f1ClassProfileRecord(t *testing.T, body string) drwaStartupRecordInput {
	t.Helper()
	dir := t.TempDir()
	member := func(name, raw string) drwaStartupMember {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(raw), 0600))
		pin := sha256.Sum256([]byte(raw))
		return drwaStartupMember{Path: p, SHA256: hex.EncodeToString(pin[:]), Bytes: int64(len(raw))}
	}
	profile := member("profile.json", body)
	release := member("release.json", `{"profile_sha256":"`+profile.SHA256+`"}`)
	return drwaStartupRecordInput{Profile: profile, Release: release, MinimumMaxEverTokens: 64, MinimumRegistryProofBytes: 1048576}
}

func TestQualF1StartupActionClassesExactPinnedSelection(t *testing.T) {
	record := f1ClassProfileRecord(t, f1ProfilePrefix+`,"action_classes":`+f1ClassList+`}`)
	got, _, err := readDRWAStartupMinimum(record)
	require.NoError(t, err)
	want := []config.DRWAActionClass{{Name: "TEST_NETWORK_CLASS", SubjectKind: 4}, {Name: "TEST_TOKEN_CLASS", SubjectKind: 1, TokenAffecting: true}}
	require.Equal(t, want, got.ActionClasses)
	// A changed list without an independently re-pinned member still refuses.
	raw, err := os.ReadFile(record.Profile.Path)
	require.NoError(t, err)
	changed := bytes.Replace(raw, []byte("TEST_TOKEN_CLASS"), []byte("TEST_WRONG_CLASS"), 1)
	require.Len(t, changed, len(raw))
	require.NoError(t, os.WriteFile(record.Profile.Path, changed, 0600))
	_, _, err = readDRWAStartupMinimum(record)
	require.ErrorIs(t, err, errDRWAStartupRecord)
}

func TestQualF1StartupActionClassesMalformedDeclarationsRefuse(t *testing.T) {
	for _, tc := range []struct{ name, fragment string }{
		{"null list", `"action_classes":null`},
		{"not a list", `"action_classes":{}`},
		{"case alias", `"ACTION_CLASSES":` + f1ClassList},
		{"two aliases", `"action_classes":[], "Action_Classes":` + f1ClassList},
		{"duplicate top field", `"action_classes":[], "action_classes":` + f1ClassList},
		{"escaped duplicate top field", `"action_classes":[], "action_classe\u0073":` + f1ClassList},
		{"null entry", `"action_classes":[null]`},
		{"missing field", `"action_classes":[{"Name":"TEST","SubjectKind":1}]`},
		{"name alias", `"action_classes":[{"name":"TEST","SubjectKind":1,"TokenAffecting":true}]`},
		{"duplicate entry field", `"action_classes":[{"Name":"A","Name":"B","SubjectKind":1,"TokenAffecting":true}]`},
		{"entry field alias", `"action_classes":[{"Name":"TEST","SubjectKind":1,"TokenAffecting":true,"tokenaffecting":false}]`},
		{"unknown entry field", `"action_classes":[{"Name":"TEST","SubjectKind":1,"TokenAffecting":true,"Other":1}]`},
		{"wrong kind type", `"action_classes":[{"Name":"TEST","SubjectKind":"1","TokenAffecting":true}]`},
		{"overflow kind", `"action_classes":[{"Name":"TEST","SubjectKind":256,"TokenAffecting":true}]`},
		{"null name", `"action_classes":[{"Name":null,"SubjectKind":1,"TokenAffecting":true}]`},
		{"null kind", `"action_classes":[{"Name":"TEST","SubjectKind":null,"TokenAffecting":true}]`},
		{"null flag", `"action_classes":[{"Name":"TEST","SubjectKind":1,"TokenAffecting":null}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := f1ClassProfileRecord(t, f1ProfilePrefix+","+tc.fragment+"}")
			minimum, _, err := readDRWAStartupMinimum(record)
			require.ErrorIs(t, err, errDRWAStartupRecord)
			require.Equal(t, config.DRWAMinimumGenesis{}, minimum)
		})
	}
	_, err := readDRWAStartupActionClasses([]byte("[]"))
	require.ErrorIs(t, err, errDRWAStartupRecord)
}

func f1ClassGenesisIdentity(t *testing.T, minimum config.DRWAMinimumGenesis) *drwa.DeploymentIdentity {
	t.Helper()
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	db := integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	limits := &drwa.InitialProgrammeLimits{Files: 2, FileBytes: 4096, AggregateBytes: 8192, RecordBytes: 4096,
		FieldBytes: 2048, RoleBytes: 64, Members: 5, Records: 128, RetainedBytes: 131072, NewRecordsPerEpoch: 128,
		AdmissionRole: []byte("admission"), IndependentRole: []byte("independent")}
	owner, programme := bytes.Repeat([]byte{1}, 32), []byte("test-programme")
	a, _ := b.Keys(0)
	i, _ := b.Keys(1)
	raw := b.Frame([]byte("DRWA/INITIAL_PROGRAMME_APPOINTMENT/candidate1"), owner, programme,
		b.SetBody(bytes.Repeat([]byte{'A'}, 32), 0, 3, a, limits.AdmissionRole, owner, programme),
		b.SetBody(bytes.Repeat([]byte{'B'}, 32), 1, 3, i, limits.IndependentRole, owner, programme),
		bytes.Repeat([]byte{0xab}, 32))
	evidence, err := drwa.DecodeInitialProgrammeEvidence(raw, "synthetic", "pin", limits, m, h)
	require.NoError(t, err)
	stage, err := drwa.PrepareInitialProgrammeGenesis(db, []drwa.InitialProgrammeEvidence{evidence}, limits, &minimum, m, h, 0)
	require.NoError(t, err)
	require.NoError(t, stage())
	root, err := db.Commit()
	require.NoError(t, err)
	got, err := drwa.CommittedActionClasses(db, m, h, limits.RecordBytes)
	if len(minimum.ActionClasses) == 0 {
		require.ErrorIs(t, err, drwa.ErrActionClasses)
	} else {
		require.NoError(t, err)
		require.Equal(t, minimum.ActionClasses, got)
	}
	// Real canonical meta-header and deployment-identity decoder; the only
	// variable in the comparison is the native committed genesis state.
	header, err := m.Marshal(&block.MetaBlock{RootHash: root})
	require.NoError(t, err)
	chain := []byte("local-testnet")
	hash := h.Compute(string(header))
	domain, err := common.ComputeDRWANetworkDomain(chain, hash, h)
	require.NoError(t, err)
	encoded := b.Frame([]byte("DRWA/DEPLOYMENT-IDENTITY/v1"), chain, make([]byte, 4), header, hash, domain)
	pin := sha256.Sum256(encoded)
	identity, err := drwa.DecodeDeploymentIdentity(encoded, pin[:], chain, 0, drwa.DeploymentIdentityBounds{Bytes: 4096, ChainIDBytes: 64, HeaderBytes: 2048}, m, h)
	require.NoError(t, err)
	return identity
}

func TestQualF1StartupActionClassesChangeGenesisIdentityNotJustProfileDigest(t *testing.T) {
	record := f1ClassProfileRecord(t, f1ProfilePrefix+`,"action_classes":`+f1ClassList+`}`)
	parsed, _, err := readDRWAStartupMinimum(record)
	require.NoError(t, err)
	expected := parsed
	expected.ActionClasses = []config.DRWAActionClass{{Name: "TEST_NETWORK_CLASS", SubjectKind: 4}, {Name: "TEST_TOKEN_CLASS", SubjectKind: 1, TokenAffecting: true}}
	// Identical selected profile and release digests on all paths.
	legacyOmission := expected
	legacyOmission.ActionClasses = nil
	derived := f1ClassGenesisIdentity(t, expected)
	startup := f1ClassGenesisIdentity(t, parsed)
	omitted := f1ClassGenesisIdentity(t, legacyOmission)
	require.Equal(t, derived.Raw(), startup.Raw())
	require.NotEqual(t, derived.Header(), omitted.Header())
	require.NotEqual(t, derived.GenesisHash(), omitted.GenesisHash())
	require.NotEqual(t, derived.Domain(), omitted.Domain())

	// A package with a classless profile keeps the precise old layout,
	// including the optional explicitly empty list (same profile digest).
	for _, body := range []string{f1ProfilePrefix + "}", f1ProfilePrefix + `,"action_classes":[]}`} {
		record = f1ClassProfileRecord(t, body)
		parsed, _, err = readDRWAStartupMinimum(record)
		require.NoError(t, err)
		require.Nil(t, parsed.ActionClasses)
		profilePin, err := drwaStartupDigest(record.Profile.SHA256)
		require.NoError(t, err)
		releasePin, err := drwaStartupDigest(record.Release.SHA256)
		require.NoError(t, err)
		legacy := config.DRWAMinimumGenesis{ProfileDigest: profilePin, ReleaseDigest: releasePin, MaxEverTokens: 64, RegistryProofBytes: 1048576}
		require.Equal(t, f1ClassGenesisIdentity(t, legacy).Raw(), f1ClassGenesisIdentity(t, parsed).Raw())
	}
}
