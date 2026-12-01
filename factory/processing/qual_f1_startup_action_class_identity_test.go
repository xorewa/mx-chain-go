package processing

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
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

func TestQualF1NativeIdentityRefusesClassOmissionFromSealedGenesis(t *testing.T) {
	// Keep profile/release identities and all other genesis inputs equal.
	// Only the committed action class differs. The real native identity
	// comparison must refuse the canonical header from the omitted-class
	// genesis, not accept it as though the sealed list were optional.
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	limits := qualStageALimits()
	evidence, err := drwa.DecodeInitialProgrammeEvidence(qualStageARaw(t), "synthetic", "pin", limits, m, h)
	require.NoError(t, err)
	genesis := func(classes []config.DRWAActionClass) *block.MetaBlock {
		db := integrationtests.CreateInMemoryShardAccountsDB()
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		minimum := config.DRWAMinimumGenesis{ProfileDigest: [32]byte{1}, ReleaseDigest: [32]byte{2}, MaxEverTokens: 64, RegistryProofBytes: 1048576, ActionClasses: classes}
		stage, err := drwa.PrepareInitialProgrammeGenesis(db, []drwa.InitialProgrammeEvidence{evidence}, limits, &minimum, m, h, 17)
		require.NoError(t, err)
		require.NoError(t, stage())
		root, err := db.Commit()
		require.NoError(t, err)
		return &block.MetaBlock{Epoch: 17, RootHash: root}
	}
	declared := genesis([]config.DRWAActionClass{{Name: "TEST_TOKEN_CLASS", SubjectKind: 1, TokenAffecting: true}})
	omitted := genesis(nil)
	require.NotEqual(t, declared.RootHash, omitted.RootHash)
	header, err := m.Marshal(declared)
	require.NoError(t, err)
	chain := []byte("synthetic chain")
	hash := h.Compute(string(header))
	domain, err := common.ComputeDRWANetworkDomain(chain, hash, h)
	require.NoError(t, err)
	raw := b.Frame([]byte("DRWA/DEPLOYMENT-IDENTITY/v1"), chain, b.U32(17), header, hash, domain)
	pin := sha256.Sum256(raw)

	// A valid startup fixture must succeed for an identical header; the
	// mismatch must not be a false positive caused by some other missing
	// startup prerequisite. Each case has a fresh independently rooted store.
	for _, tc := range []struct {
		name   string
		actual *block.MetaBlock
		refuse bool
	}{{"matching class-bearing genesis", declared, false}, {"omitted class", omitted, true}} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _ := sp259GenesisPreparationFixture(t)
			f.drwaInitialProgrammeStartup.Minimum = config.DRWAMinimumGenesis{
				ProfileDigest: [32]byte{1}, ReleaseDigest: [32]byte{2}, MaxEverTokens: 64, RegistryProofBytes: 1048576,
				ActionClasses: []config.DRWAActionClass{{Name: "TEST_TOKEN_CLASS", SubjectKind: 1, TokenAffecting: true}},
			}
			path := f.coreData.PathHandler().DatabasePath()
			require.NoError(t, os.WriteFile(f.drwaDeploymentIdentity.Path, raw, 0600))
			f.drwaDeploymentIdentity.SHA256 = hex.EncodeToString(pin[:])
			loaded, err := f.prepareOriginalDRWAGenesis()
			require.NoError(t, err)
			require.Equal(t, header, loaded.Header())
			unit, err := f.openFinalizedDRWAGenesis(loaded, tc.actual)
			if tc.refuse {
				require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
				require.Nil(t, unit)
				unitPath, pathErr := drwaIdentityPath(path)
				require.NoError(t, pathErr)
				require.NoFileExists(t, unitPath)
				require.Nil(t, f.drwaIdentityOwner.unit)
				return
			}
			require.NoError(t, err)
			require.Equal(t, domain, unit.Domain())
			require.NoError(t, unit.Close())
		})
	}
}
