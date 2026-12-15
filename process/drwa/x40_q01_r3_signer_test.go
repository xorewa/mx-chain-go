package drwa

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/stretchr/testify/require"
)

const x40Q01R3PayerLabel = "DRWA/X40/Q01-R3/SYNTHETIC-ONLY/PAYER/v1/2"
const x40Q01R3PayerHex = "d1fccea9eb82ff089b8a43df94479d402fd26f41e1b48b92693cac3bf3e797b4"

// x40Q01R3SyntheticSigner is TEST ONLY: its seed is publicly derivable.
// Never use it to authorize a real transaction or retain its private bytes.
func x40Q01R3SyntheticSigner(t *testing.T) (crypto.PrivateKey, []byte) {
	t.Helper()
	seed := sha256.Sum256([]byte(x40Q01R3PayerLabel))
	keygen := signing.NewKeyGenerator(ed25519.NewEd25519())
	key, err := keygen.PrivateKeyFromByteArray(seed[:])
	require.NoError(t, err)
	address, err := key.GeneratePublic().ToByteArray()
	require.NoError(t, err)
	require.Equal(t, x40Q01R3PayerHex, hex.EncodeToString(address))
	return key, address
}

func TestX40Q01R3SyntheticSignerDerivation(t *testing.T) {
	key, address := x40Q01R3SyntheticSigner(t)
	signer := &singlesig.Ed25519Signer{}
	message := []byte("X40 Q01 R3 synthetic-only signer check")
	signature, err := signer.Sign(key, message)
	require.NoError(t, err)
	require.NoError(t, signer.Verify(key.GeneratePublic(), message, signature))
	require.Len(t, address, 32)
}
