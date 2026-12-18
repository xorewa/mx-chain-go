package drwa_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/mcl"
	llsig "github.com/multiversx/mx-chain-crypto-go/signing/mcl/multisig"
	"github.com/multiversx/mx-chain-crypto-go/signing/mcl/singlesig"
	"github.com/multiversx/mx-chain-crypto-go/signing/multisig"
	"github.com/multiversx/mx-chain-go/common"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/headerCheck"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMocks "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/cryptoMocks"
	dataRetrieverMocks "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/genericMocks"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	"github.com/stretchr/testify/require"
)

// claudeExt4Roster is a four-validator roster per shard, like the EXT-4
// devnet (consensus size 4, threshold 3). Keys stay in memory only.
type claudeExt4Roster struct {
	kg      crypto.KeyGenerator
	ms      crypto.MultiSignerV2
	private map[uint32][]crypto.PrivateKey
	public  map[uint32][]crypto.PublicKey
	encoded map[uint32][]string
}

func newClaudeExt4Roster(t *testing.T) *claudeExt4Roster {
	kg := signing.NewKeyGenerator(mcl.NewSuiteBLS12())
	ms, err := multisig.NewBLSMultisig(&llsig.BlsMultiSignerKOSK{}, kg)
	require.NoError(t, err)
	r := &claudeExt4Roster{kg: kg, ms: ms, private: map[uint32][]crypto.PrivateKey{}, public: map[uint32][]crypto.PublicKey{}, encoded: map[uint32][]string{}}
	for _, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
		for i := 0; i < 4; i++ {
			sk, pk := kg.GeneratePair()
			raw, err := pk.ToByteArray()
			require.NoError(t, err)
			r.private[shard] = append(r.private[shard], sk)
			r.public[shard] = append(r.public[shard], pk)
			r.encoded[shard] = append(r.encoded[shard], string(raw))
		}
	}
	return r
}

// sign produces the native aggregate of the signers selected by bitmap.
func (r *claudeExt4Roster) sign(p *block.HeaderProof, bitmap byte) error {
	var keys []crypto.PublicKey
	var shares [][]byte
	for i := 0; i < 4; i++ {
		if bitmap&(1<<i) == 0 {
			continue
		}
		share, err := r.ms.CreateSignatureShareV2(r.private[p.HeaderShardId][i], p.HeaderHash)
		if err != nil {
			return err
		}
		keys = append(keys, r.public[p.HeaderShardId][i])
		shares = append(shares, share)
	}
	aggregated, err := r.ms.AggregateSigsV2(keys, shares)
	if err != nil {
		return err
	}
	p.AggregatedSignature, p.PubKeysBitmap = aggregated, []byte{bitmap}
	return nil
}

func (r *claudeExt4Roster) verifier(t *testing.T, args drwa.ArgsResultAccountReader) *headerCheck.HeaderSigVerifier {
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	flags.AddActiveFlags(common.AndromedaFlag)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
		return flag == common.AndromedaFlag && epoch == 4
	}
	v, err := headerCheck.NewHeaderSigVerifier(&headerCheck.ArgsHeaderSigVerifier{
		Marshalizer: args.Marshaller, Hasher: args.Hasher, KeyGen: r.kg, SingleSigVerifier: &singlesig.BlsSingleSigner{},
		MultiSigContainer: &cryptoMocks.MultiSignerContainerStub{GetMultiSignerCalled: func(uint32) (crypto.MultiSignerV2, error) { return r.ms, nil }},
		NodesCoordinator: &shardingMocks.NodesCoordinatorMock{GetAllEligibleValidatorsPublicKeysForShardCalled: func(_ uint32, shard uint32) ([]string, error) {
			keys, found := r.encoded[shard]
			if !found {
				return nil, errors.New("no test roster")
			}
			return keys, nil
		}},
		FallbackHeaderValidator: &testscommon.FallBackHeaderValidatorStub{}, EnableEpochsHandler: flags,
		HeadersPool: &mock.HeadersCacherStub{}, ProofsPool: &dataRetrieverMocks.ProofsPoolMock{}, StorageService: &genericMocks.ChainStorerMock{},
		PubKeysHandler: &consensusMocks.SigningHandlerStub{GetPubKeysFromBytesCalled: func(raw [][]byte) ([]crypto.PublicKey, error) {
			out := make([]crypto.PublicKey, 0, len(raw))
			for _, key := range raw {
				p, e := r.kg.PublicKeyFromByteArray(key)
				if e != nil {
					return nil, e
				}
				out = append(out, p)
			}
			return out, nil
		}},
	})
	require.NoError(t, err)
	return v
}

func (r *claudeExt4Roster) fixture(t *testing.T, change func(*block.HeaderProof) error) canonicalNativeFixture {
	f := drwa.NewCanonicalResultTestFixture(t, 1, 2)
	args := f.ReaderArgs()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	flags.AddActiveFlags(common.AndromedaFlag)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
		return flag == common.AndromedaFlag && epoch == 4
	}
	validator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{Hasher: args.Hasher, Marshalizer: args.Marshaller, EnableEpochsHandler: flags})
	require.NoError(t, err)
	integrity, err := headerCheck.NewHeaderIntegrityVerifier([]byte("unit-chain"), &testscommon.HeaderVersionHandlerStub{})
	require.NoError(t, err)
	f.SetNativeValidators(validator, integrity)
	f.InstallNativeProofVerifier(t, r.verifier(t, args), change)
	return f
}

// EXT-4 sign-off 1(a)/(b) on the real consumer: the native HeaderSigVerifier
// with BLS KOSK multisignatures over a four-validator roster (threshold 3),
// through DRWA's canonical result import. Two different valid proof copies
// of the same headers (signers {0,1,2,3} and {0,1,2}) produce identical
// canonical reads and identical DRWA state; each invalid copy fails closed
// and leaves the state unchanged.
func TestClaudeExt4RealProofCopiesGiveIdenticalImportAndInvalidFailsClosed(t *testing.T) {
	r := newClaudeExt4Roster(t)
	all := r.fixture(t, func(p *block.HeaderProof) error { return r.sign(p, 0x0f) })
	three := r.fixture(t, func(p *block.HeaderProof) error { return r.sign(p, 0x07) })
	require.NotEqual(t, all.ExportWitness(t), three.ExportWitness(t), "the copies carry different signer sets")

	leftRead, err := all.ReadCanonical()
	require.NoError(t, err)
	rightRead, err := three.ReadCanonical()
	require.NoError(t, err)
	require.Equal(t, leftRead, rightRead)
	require.NoError(t, all.ImportCanonical())
	require.NoError(t, three.ImportCanonical())
	require.Equal(t, all.P13Snapshot(t), three.P13Snapshot(t), "DRWA state does not depend on which valid copy arrived")

	for name, change := range map[string]func(*block.HeaderProof) error{
		"bad_signature": func(p *block.HeaderProof) error {
			if err := r.sign(p, 0x0f); err != nil {
				return err
			}
			p.AggregatedSignature[0] ^= 1
			return nil
		},
		"well_formed_signature_of_another_message": func(p *block.HeaderProof) error {
			hash := p.HeaderHash
			p.HeaderHash = append(append([]byte(nil), hash...), 1)
			err := r.sign(p, 0x0f)
			p.HeaderHash = hash
			return err
		},
		"bitmap_below_threshold": func(p *block.HeaderProof) error { return r.sign(p, 0x03) },
		"bitmap_not_matching_signers": func(p *block.HeaderProof) error {
			if err := r.sign(p, 0x07); err != nil {
				return err
			}
			p.PubKeysBitmap = []byte{0x0e}
			return nil
		},
		"wrong_header_hash": func(p *block.HeaderProof) error {
			if err := r.sign(p, 0x0f); err != nil {
				return err
			}
			p.HeaderHash = append([]byte(nil), p.HeaderHash...)
			p.HeaderHash[0] ^= 1
			return nil
		},
		"wrong_epoch": func(p *block.HeaderProof) error {
			if err := r.sign(p, 0x0f); err != nil {
				return err
			}
			p.HeaderEpoch++
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := r.fixture(t, change)
			before := f.P13Snapshot(t)
			_, readErr := f.ReadCanonical()
			require.Error(t, readErr)
			importErr := f.ImportCanonical()
			require.Error(t, importErr)
			t.Logf("read refusal: %v; import refusal: %v", readErr, importErr)
			require.Equal(t, before, f.P13Snapshot(t))
		})
	}
}
