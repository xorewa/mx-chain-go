package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/stretchr/testify/require"
)

type x70A1FinalPublic struct {
	G6, Intent, Creator, Decision, CreationProfile             []byte
	IntentFields, CreatorFields, DecisionFields, ProfileFields [][]byte
	ProposedBodies                                             [][]byte
	Identity                                                   *drwa.DeploymentIdentity
}

func x70A1PinnedBytes(t *testing.T, name, want string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	require.Equal(t, want, hex.EncodeToString(x70A1SHA(raw)), name)
	return raw
}

func x70A1FinalInputs(t *testing.T) x70A1FinalPublic {
	t.Helper()
	var out x70A1FinalPublic
	out.G6 = x70A1PinnedBytes(t, "x70_a1_initial_programme.bin", "b94947e31e64bc753360eac3ba7cd63fe991a229f7b232331bed5df6606ca908")
	out.Intent = x70A1PinnedBytes(t, "BOOTSTRAP_INTENT_BODY.bin", "35836fb739108a8b556f0a758632f022001f2223d51215cec8ad15e74bfc4fb8")
	out.Creator = x70A1PinnedBytes(t, "CREATOR_BODY.bin", "ead452aea66b3aabe8e614f92c772d3f37c36707d8fabd64e96803c2dd7be793")
	selectionRaw := x70A1PinnedBytes(t, "x70_a1_body_selection.json", "59aca5665331fa8776e8deacad8084f4a63fc9d48c62fd5dbb8a8a4fdf94440d")
	var selection struct {
		DecisionBodyHex    string `json:"decision_body_hex"`
		CreationProfileHex string `json:"creation_profile_hex"`
		DomainHex          string `json:"domain_hex"`
		IntentIDHex        string `json:"intent_id_hex"`
	}
	require.NoError(t, json.Unmarshal(selectionRaw, &selection))
	decode := func(value string) []byte { raw, err := hex.DecodeString(value); require.NoError(t, err); return raw }
	out.Decision, out.CreationProfile = decode(selection.DecisionBodyHex), decode(selection.CreationProfileHex)
	out.IntentFields, out.CreatorFields = x70A1Fields(t, out.Intent), x70A1Fields(t, out.Creator)
	out.DecisionFields, out.ProfileFields = x70A1Fields(t, out.Decision), x70A1Fields(t, out.CreationProfile)
	require.Len(t, out.IntentFields, 16)
	require.Len(t, out.CreatorFields, 6)
	require.Len(t, out.DecisionFields, 6)
	require.Len(t, out.ProfileFields, 14)
	out.ProposedBodies = x70A1Fields(t, out.IntentFields[11])
	require.Len(t, out.ProposedBodies, 8)
	identityRaw := x70A1PinnedBytes(t, "x70_a1_deployment_identity.bin", "653eaddec76430e995ac1ca028ff0370a28db4f96a7d9f234c01049536d57634")
	parts := x70A1Fields(t, identityRaw)
	require.Len(t, parts, 6)
	require.Len(t, parts[2], 4)
	identityPin := sha256.Sum256(identityRaw)
	var err error
	out.Identity, err = drwa.DecodeDeploymentIdentity(identityRaw, identityPin[:], parts[1], binary.BigEndian.Uint32(parts[2]),
		drwa.DeploymentIdentityBounds{Bytes: 4096, ChainIDBytes: 64, HeaderBytes: 2048},
		&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	require.NoError(t, err)
	require.Equal(t, decode(selection.DomainHex), out.Identity.Domain())
	require.Len(t, decode(selection.IntentIDHex), 32)
	return out
}

func x70A1MirrorBalance(t *testing.T, source *qualSP218SIssuerShard, payer []byte, targetDecimal string) {
	t.Helper()
	account, err := source.store.LoadAccount(payer)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	target, ok := new(big.Int).SetString(targetDecimal, 10)
	require.True(t, ok)
	delta := new(big.Int).Sub(target, user.GetBalance())
	if delta.Sign() >= 0 {
		require.NoError(t, user.AddToBalance(delta))
	} else {
		require.NoError(t, user.SubFromBalance(new(big.Int).Neg(delta)))
	}
	require.NoError(t, source.store.SaveAccount(user))
	_, err = source.store.Commit()
	require.NoError(t, err)
	require.Equal(t, targetDecimal, source.account(payer).balance)
}

func x70A1ProposedMirror(t *testing.T, selected [][]byte, owner, programme []byte,
	paMembers, independentMembers [][]byte, paRole, independentRole []byte) ([][]byte, []byte) {
	t.Helper()
	proposed := make([][]byte, len(selected))
	var pa []byte
	for i, raw := range selected {
		f := x70A1Fields(t, raw)
		require.Len(t, f, 9)
		require.Equal(t, uint64(0), binary.BigEndian.Uint64(f[2]))
		require.Equal(t, uint64(3), binary.BigEndian.Uint64(f[4]))
		members := x70A1Fields(t, f[5])
		require.Len(t, members, 5)
		parts := x70A1Fields(t, f[6])
		require.Len(t, parts, 3)
		require.Equal(t, programme, parts[2])
		if bytes.Equal(parts[0], paRole) {
			members = paMembers
		} else if bytes.Equal(parts[0], independentRole) {
			members = independentMembers
		}
		proposed[i] = drwaBuilders.SetBody(f[1], 0, 3, members, parts[0], owner, programme)
		require.Len(t, proposed[i], len(raw), "proposed set %d", i)
		x70A1AssertSetShape(t, raw, proposed[i])
		if bytes.Equal(parts[0], paRole) {
			pa = proposed[i]
		}
	}
	require.NotEmpty(t, pa)
	return proposed, pa
}

func x70A1AssertSetShape(t *testing.T, selected, mirror []byte) {
	t.Helper()
	require.Len(t, mirror, len(selected))
	oldFields, newFields := x70A1Fields(t, selected), x70A1Fields(t, mirror)
	require.Len(t, newFields, len(oldFields))
	for _, stable := range []int{0, 1, 2, 3, 4, 7, 8} {
		require.Equal(t, oldFields[stable], newFields[stable], "authority stable field %d", stable)
	}
	oldMembers, newMembers := x70A1Fields(t, oldFields[5]), x70A1Fields(t, newFields[5])
	require.Len(t, newMembers, len(oldMembers))
	for i := range oldMembers {
		require.Len(t, newMembers[i], len(oldMembers[i]), "authority member key %d", i)
	}
	oldScope, newScope := x70A1Fields(t, oldFields[6]), x70A1Fields(t, newFields[6])
	require.Len(t, newScope, len(oldScope))
	require.Equal(t, oldScope[0], newScope[0], "authority role")
	require.Len(t, newScope[1], len(oldScope[1]), "authority owner address")
	require.Equal(t, oldScope[2], newScope[2], "authority programme")
}
