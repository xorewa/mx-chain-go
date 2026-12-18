package processing

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/mcl"
	llsig "github.com/multiversx/mx-chain-crypto-go/signing/mcl/multisig"
	"github.com/multiversx/mx-chain-crypto-go/signing/mcl/singlesig"
	"github.com/multiversx/mx-chain-crypto-go/signing/multisig"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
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

// claudeExt4Signers is a real BLS KOSK roster of four validators per shard
// (consensus size 4, threshold 3, as on the EXT-4 devnet) behind the native
// HeaderSigVerifier. Keys stay in memory only.
type claudeExt4Signers struct {
	kg       crypto.KeyGenerator
	ms       crypto.MultiSignerV2
	private  map[uint32][]crypto.PrivateKey
	public   map[uint32][]crypto.PublicKey
	verifier *headerCheck.HeaderSigVerifier
}

func newClaudeExt4Signers(t *testing.T) *claudeExt4Signers {
	kg := signing.NewKeyGenerator(mcl.NewSuiteBLS12())
	ms, err := multisig.NewBLSMultisig(&llsig.BlsMultiSignerKOSK{}, kg)
	require.NoError(t, err)
	s := &claudeExt4Signers{kg: kg, ms: ms, private: map[uint32][]crypto.PrivateKey{}, public: map[uint32][]crypto.PublicKey{}}
	encoded := map[uint32][]string{}
	for _, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
		for i := 0; i < 4; i++ {
			sk, pk := kg.GeneratePair()
			raw, err := pk.ToByteArray()
			require.NoError(t, err)
			s.private[shard] = append(s.private[shard], sk)
			s.public[shard] = append(s.public[shard], pk)
			encoded[shard] = append(encoded[shard], string(raw))
		}
	}
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	flags.AddActiveFlags(common.AndromedaFlag)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.AndromedaFlag }
	s.verifier, err = headerCheck.NewHeaderSigVerifier(&headerCheck.ArgsHeaderSigVerifier{
		Marshalizer: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), KeyGen: kg, SingleSigVerifier: &singlesig.BlsSingleSigner{},
		MultiSigContainer: &cryptoMocks.MultiSignerContainerStub{GetMultiSignerCalled: func(uint32) (crypto.MultiSignerV2, error) { return ms, nil }},
		NodesCoordinator: &shardingMocks.NodesCoordinatorMock{GetAllEligibleValidatorsPublicKeysForShardCalled: func(_ uint32, shard uint32) ([]string, error) {
			keys, found := encoded[shard]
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
				p, e := kg.PublicKeyFromByteArray(key)
				if e != nil {
					return nil, e
				}
				out = append(out, p)
			}
			return out, nil
		}},
	})
	require.NoError(t, err)
	return s
}

// proof signs the header hash with the signers in bitmap; change may then
// alter the proof to make an invalid copy.
func (s *claudeExt4Signers) proof(t *testing.T, h claudeExt4Header, bitmap byte, change func(*block.HeaderProof)) (*block.HeaderProof, []byte) {
	t.Helper()
	p := &block.HeaderProof{HeaderHash: h.hash, HeaderEpoch: h.header.GetEpoch(), HeaderNonce: h.header.GetNonce(),
		HeaderShardId: h.header.GetShardID(), HeaderRound: h.header.GetRound(), IsStartOfEpoch: h.header.IsStartOfEpochBlock()}
	var keys []crypto.PublicKey
	var shares [][]byte
	for i := 0; i < 4; i++ {
		if bitmap&(1<<i) == 0 {
			continue
		}
		share, err := s.ms.CreateSignatureShareV2(s.private[p.HeaderShardId][i], p.HeaderHash)
		require.NoError(t, err)
		keys, shares = append(keys, s.public[p.HeaderShardId][i]), append(shares, share)
	}
	aggregated, err := s.ms.AggregateSigsV2(keys, shares)
	require.NoError(t, err)
	p.AggregatedSignature, p.PubKeysBitmap = aggregated, []byte{bitmap}
	if change != nil {
		change(p)
	}
	raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(p)
	require.NoError(t, err)
	return p, raw
}

// served decodes the proof the DRWA source serves and runs the native
// header proof verification on it, as a DRWA finality consumer does.
func (s *claudeExt4Signers) served(t *testing.T, n *claudeExt4Node, h claudeExt4Header) ([]byte, error) {
	t.Helper()
	proof, err := n.e.Proof(h.header.GetShardID(), h.hash)
	require.NoError(t, err)
	raw, err := n.e.marshaller.Marshal(proof)
	require.NoError(t, err)
	return raw, s.verifier.VerifyHeaderProof(proof)
}

// EXT-4 sign-off 1(a) and 1(b) on the node's retention path with real BLS
// proofs verified by the native HeaderSigVerifier.
func TestClaudeExt4RealBLSProofCopiesAcrossShuffleRestart(t *testing.T) {
	s := newClaudeExt4Signers(t)
	for _, tc := range []struct {
		name   string
		shared func(t *testing.T) claudeExt4Header
	}{
		{"metachain_header", func(t *testing.T) claudeExt4Header { return claudeExt4Meta(t, 643) }},
		{"shard_header", func(t *testing.T) claudeExt4Header { return claudeExt4Shard(t, 0, 643) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.shared(t)
			first, firstRaw := s.proof(t, h, 0x0f, nil)
			second, secondRaw := s.proof(t, h, 0x07, nil)
			require.NoError(t, s.verifier.VerifyHeaderProof(first))
			require.NoError(t, s.verifier.VerifyHeaderProof(second))
			require.NotEqual(t, firstRaw, secondRaw)

			n, err := claudeExt4Open(t, t.TempDir(), true)
			require.NoError(t, err)
			n.save(h, firstRaw)
			n, err = n.softRestart()
			require.NoError(t, err)
			n.save(h, secondRaw)
			// Invalid copies with the header's coordinates never replace the
			// retained valid proof; each fails the native verification.
			for name, change := range map[string]func(*block.HeaderProof){
				"bad_signature":          func(p *block.HeaderProof) { p.AggregatedSignature = second.AggregatedSignature },
				"bitmap_below_threshold": func(p *block.HeaderProof) { p.PubKeysBitmap = []byte{0x03} },
			} {
				invalid, invalidRaw := s.proof(t, h, 0x0f, change)
				require.Error(t, s.verifier.VerifyHeaderProof(invalid), name)
				n.observe(dataRetriever.ProofsUnit, h.header, h.hash, invalidRaw)
			}
			n.requireHealthy(h, firstRaw)
			n, err = n.softRestart()
			require.NoError(t, err)
			n.requireHealthy(h, firstRaw)
			raw, verifyErr := s.served(t, n, h)
			require.Equal(t, firstRaw, raw)
			require.NoError(t, verifyErr)

			// The other arrival order retains the other valid copy; both
			// verify, and the header record is the same.
			m, err := claudeExt4Open(t, t.TempDir(), true)
			require.NoError(t, err)
			m.save(h, secondRaw)
			m, err = m.softRestart()
			require.NoError(t, err)
			m.save(h, firstRaw)
			m.requireHealthy(h, secondRaw)
			raw, verifyErr = s.served(t, m, h)
			require.Equal(t, secondRaw, raw)
			require.NoError(t, verifyErr)
			for _, node := range []*claudeExt4Node{n, m} {
				header, err := node.e.windowStore.read(claudeExt4Unit(h), h.hash, nil)
				require.NoError(t, err)
				require.Equal(t, h.raw, header)
			}
			n.close()
			m.close()
		})
	}
}

// 1(b): an invalid copy that is retained first (the native pool admits only
// verified proofs, so this needs a tampered store) is served, and the native
// verification refuses it: the consumer fails closed. A proof of another
// header or epoch is refused by retention and revokes continuity.
func TestClaudeExt4RealBLSInvalidProofsFailClosed(t *testing.T) {
	s := newClaudeExt4Signers(t)
	h := claudeExt4Meta(t, 700)
	t.Run("invalid_first_copy_served_then_refused_by_verifier", func(t *testing.T) {
		n, err := claudeExt4Open(t, t.TempDir(), true)
		require.NoError(t, err)
		defer n.close()
		other, _ := s.proof(t, h, 0x07, nil)
		_, invalidRaw := s.proof(t, h, 0x0f, func(p *block.HeaderProof) { p.AggregatedSignature = other.AggregatedSignature })
		n.save(h, invalidRaw)
		_, validRaw := s.proof(t, h, 0x0f, nil)
		n.save(h, validRaw)
		raw, verifyErr := s.served(t, n, h)
		require.Equal(t, invalidRaw, raw)
		require.Error(t, verifyErr)
	})
	for name, change := range map[string]func(*block.HeaderProof){
		"wrong_header_hash": func(p *block.HeaderProof) { p.HeaderHash = claudeExt4Meta(t, 701).hash },
		"wrong_epoch":       func(p *block.HeaderProof) { p.HeaderEpoch++ },
		"wrong_shard":       func(p *block.HeaderProof) { p.HeaderShardId = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			invalid, invalidRaw := s.proof(t, h, 0x0f, change)
			// The native interceptor runs both checks
			// (interceptedEquivalentProof.go CheckValidity).
			require.True(t, common.VerifyProofAgainstHeader(invalid, h.header) != nil || s.verifier.VerifyHeaderProof(invalid) != nil)
			n, err := claudeExt4Open(t, t.TempDir(), true)
			require.NoError(t, err)
			n.save(h, invalidRaw)
			require.Error(t, n.e.windowFault)
			require.True(t, n.e.windowRevoked)
			_, err = n.softRestart()
			require.ErrorIs(t, err, errNativeWindowContinuity)
		})
	}
}

// 1(c): genuine continuity faults keep the fail-stop. Capacity, a foreign
// record (an execution result of another header under this identity) and a
// tampered retained proof revoke and the next restart refuses with
// errNativeWindowContinuity. A missing or tampered history store is refused
// at the next start.
func TestClaudeExt4RealBLSGenuineContinuityFaultsStillRefuseRestart(t *testing.T) {
	s := newClaudeExt4Signers(t)
	h := claudeExt4Shard(t, 1, 800)
	_, proofRaw := s.proof(t, h, 0x0f, nil)
	revoked := func(t *testing.T, n *claudeExt4Node) {
		t.Helper()
		require.Error(t, n.e.windowFault)
		require.True(t, n.e.windowRevoked)
		witness, err := n.e.windowStore.db.Get(nativeWindowContinuityKey, nil)
		require.NoError(t, err)
		require.Empty(t, witness)
		_, err = n.softRestart()
		require.ErrorIs(t, err, errNativeWindowContinuity)
	}
	t.Run("capacity", func(t *testing.T) {
		n, err := claudeExt4OpenEntries(t, t.TempDir(), true, 2)
		require.NoError(t, err)
		n.save(h, proofRaw)
		require.NoError(t, n.e.windowFault)
		next := claudeExt4Shard(t, 1, 801)
		n.observe(dataRetriever.BlockHeaderUnit, next.header, next.hash, next.raw)
		require.ErrorIs(t, n.e.windowFault, errNativeWindowCapacity)
		revoked(t, n)
	})
	t.Run("foreign_record", func(t *testing.T) {
		n, err := claudeExt4Open(t, t.TempDir(), true)
		require.NoError(t, err)
		n.save(h, proofRaw)
		n.observe(dataRetriever.ExecutionResultsUnit, h.header, h.hash, claudeExt4Result(t, h, 1))
		require.NoError(t, n.e.windowFault)
		n.observe(dataRetriever.ExecutionResultsUnit, h.header, h.hash, claudeExt4Result(t, h, 2))
		require.ErrorIs(t, n.e.windowFault, errNativeWindowConflict)
		revoked(t, n)
	})
	t.Run("tampered_retained_proof", func(t *testing.T) {
		n, err := claudeExt4Open(t, t.TempDir(), true)
		require.NoError(t, err)
		n.save(h, proofRaw)
		key := nativeWindowKey(dataRetriever.ProofsUnit, h.hash)
		value, err := n.e.windowStore.db.Get(key, nil)
		require.NoError(t, err)
		_, tampered := s.proof(t, h, 0x0f, func(p *block.HeaderProof) { p.HeaderNonce++ })
		require.NoError(t, n.e.windowStore.db.Put(key, nativeWindowValue(nativeWindowDecodeOrigin(value), tampered), nil))
		_, valid := s.proof(t, h, 0x07, nil)
		n.observe(dataRetriever.ProofsUnit, h.header, h.hash, valid)
		require.ErrorIs(t, n.e.windowFault, errNativeWindowConflict)
		revoked(t, n)
	})
	t.Run("tampered_retained_header_refused_at_start", func(t *testing.T) {
		n, err := claudeExt4Open(t, t.TempDir(), true)
		require.NoError(t, err)
		n.save(h, proofRaw)
		key := nativeWindowKey(claudeExt4Unit(h), h.hash)
		value, err := n.e.windowStore.db.Get(key, nil)
		require.NoError(t, err)
		value = append([]byte(nil), value...)
		value[len(value)-1] ^= 1
		require.NoError(t, n.e.windowStore.db.Put(key, value, nil))
		_, err = n.softRestart()
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
	})
	t.Run("missing_history_refused_at_start", func(t *testing.T) {
		dir := t.TempDir()
		n, err := claudeExt4Open(t, dir, true)
		require.NoError(t, err)
		n.save(h, proofRaw)
		require.NoError(t, n.chain.CloseAll())
		require.NoError(t, os.RemoveAll(filepath.Join(dir, nativeWindowDirectory)))
		_, err = claudeExt4Open(t, dir, false)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
	})
}
