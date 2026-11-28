package drwa

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/hashing/keccak"
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// Closing item of SP2-78, AR-19 (architecture L1158-1164): "A native
// transaction signature, wallet personal-message signature and DRWA detached
// proof are not interchangeable formats", with cross-format rejection vectors.
// The same authority members sign the same certificate bytes in each of the
// other formats; the certificate verifier refuses every one and changes no
// state. The personal-message format is the node repository's own
// (examples/messageSign_test.go): keccak(prefix + decimal length + message).
// The transaction bytes are the native signing bytes of a transaction whose
// data field carries the certificate. The named wallet, HSM and MPC products
// of AR-19 are not exercised: none is named in an approved document.

const closingEMessagePrefix = "\x17Elrond Signed Message:\n"

func TestQualClosingECrossFormatSignaturesAreNotACertificate(t *testing.T) {
	b := qualSP278New(t)
	body := b.body()
	raw, err := encodeCertificateBody(b.codec, body)
	require.NoError(t, err)
	b.at(120)
	signers := []uint64{0, 2, 4}
	signWith := func(format func(member uint64) []byte, members ...uint64) [][]byte {
		var signatures [][]byte
		for _, member := range members {
			signature, signErr := (&singlesig.Ed25519Signer{}).Sign(b.keys[member], format(member))
			require.NoError(t, signErr)
			signatures = append(signatures, signature)
		}
		return signatures
	}
	verify := func(signatures [][]byte) error {
		return b.unchanged(func() error {
			return verifyCertificate(b.codec, b.hook, body, raw, b.set, signers, signatures, b.limits)
		})
	}
	digest := blake2b.NewBlake2b().Compute(string(raw))
	detached := func(uint64) []byte { return digest }
	require.NoError(t, verify(signWith(detached, signers...)), "positive: the detached-proof format")

	personal := func(message []byte) func(uint64) []byte {
		return func(uint64) []byte {
			return keccak.NewKeccak().Compute(fmt.Sprintf("%s%v%s", closingEMessagePrefix, len(message), message))
		}
	}
	native := func(hashed bool) func(uint64) []byte {
		return func(member uint64) []byte {
			tx := &transaction.Transaction{Nonce: 7, Value: big.NewInt(0), RcvAddr: b.set.members[member], SndAddr: b.set.members[member],
				GasPrice: 1000000000, GasLimit: 500000, Data: raw, ChainID: []byte("network domain"), Version: 1}
			if hashed {
				tx.Version, tx.Options = 2, 1
			}
			signed, txErr := tx.GetDataForSigning(testscommon.RealWorldBech32PubkeyConverter, &marshal.JsonMarshalizer{}, keccak.NewKeccak())
			require.NoError(t, txErr)
			return signed
		}
	}
	formats := map[string]func(uint64) []byte{
		"personal message over the certificate bytes":    personal(raw),
		"personal message over the certificate's digest": personal(digest),
		"native transaction carrying the certificate":    native(false),
		"native transaction signed by hash":              native(true),
		"the certificate bytes without the digest step":  func(uint64) []byte { return raw },
		"a keccak digest of the certificate bytes":       func(uint64) []byte { return keccak.NewKeccak().Compute(string(raw)) },
	}
	var keys []crypto.PrivateKey
	keys = append(keys, b.keys...)
	require.Len(t, keys, 5)
	for name, format := range formats {
		require.NotEqual(t, digest, format(0), name)
		for _, member := range signers {
			// Each foreign signature is natively valid for its own format.
			signature := signWith(format, member)[0]
			public := keys[member].GeneratePublic()
			require.NoError(t, (&singlesig.Ed25519Signer{}).Verify(public, format(member), signature), name)
		}
		require.Error(t, verify(signWith(format, signers...)), name)
		// One foreign signature among otherwise sufficient detached ones.
		mixed := signWith(detached, signers[0], signers[1])
		mixed = append(mixed, signWith(format, signers[2])...)
		require.Error(t, verify(mixed), name+": one of three")
	}
	require.NoError(t, verify(signWith(detached, signers...)), "the detached format still verifies")
}
