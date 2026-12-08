package transaction

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	native "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
)

// A local dependency failure fixture, not an authorization source. It
// delegates actual address encoding, but can report that its availability
// or width has changed during a single read-only authentication attempt.
type r24R3ChangingConverter struct {
	core.PubkeyConverter
	nilAt, widthAt       int
	nilCalls, widthCalls int
}

func (c *r24R3ChangingConverter) IsInterfaceNil() bool {
	c.nilCalls++
	return c.nilAt > 0 && c.nilCalls >= c.nilAt
}

func (c *r24R3ChangingConverter) Len() int {
	c.widthCalls++
	if c.widthAt > 0 && c.widthCalls >= c.widthAt {
		return 0
	}
	return c.PubkeyConverter.Len()
}

func TestQualR24R3OriginalSourceRefusals(t *testing.T) {
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	coord, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	source := NativeValidationSource{
		ProtoMarshalizer: &marshal.GogoProtoMarshalizer{}, SignMarshalizer: &marshal.JsonMarshalizer{},
		Hasher: blake2b.NewBlake2b(), TxSignHasher: blake2b.NewBlake2b(),
		KeyGen: signing.NewKeyGenerator(ed25519.NewEd25519()), Signer: &singlesig.Ed25519Signer{},
		Converter: converter, VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction),
		Coordinator: coord, FeeHandler: &economicsmocks.EconomicsHandlerMock{},
		ArgsParser: &testscommon.ArgumentParserMock{}, EnableEpochsHandler: &enableEpochsHandlerMock.EnableEpochsHandlerStub{},
		ChainID: "synthetic-r3-inert",
	}
	key, public := source.KeyGen.GeneratePair()
	sender, err := public.ToByteArray()
	require.NoError(t, err)
	// Ordinary inert transaction, no regulated function, no account or
	// execution owner. All cases below assert authentication refusal.
	tx := &native.Transaction{SndAddr: sender, RcvAddr: sender, Value: big.NewInt(0),
		ChainID: []byte(source.ChainID), Version: core.InitialVersionOfTransaction}
	msg, err := tx.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = source.Signer.Sign(key, msg)
	require.NoError(t, err)
	hash, err := core.CalculateHash(source.ProtoMarshalizer, source.Hasher, tx)
	require.NoError(t, err)

	for _, c := range []struct {
		name     string
		nilAt    int
		widthAt  int
		mismatch bool
		want     error
	}{
		{name: "wrong expected identity", mismatch: true, want: ErrLeaseOriginalNotAuthenticated},
		{name: "provider withdrawn at bind", nilAt: 5, want: ErrLeaseOriginalSourceIncomplete},
		{name: "provider width changed at bind", widthAt: 3, want: ErrLeaseOriginalNotAuthenticated},
	} {
		t.Run(c.name, func(t *testing.T) {
			dep := &r24R3ChangingConverter{PubkeyConverter: converter, nilAt: c.nilAt, widthAt: c.widthAt}
			providers := source
			providers.Converter = dep
			processor := &txProcessor{baseTxProcessor: &baseTxProcessor{
				hasher: source.Hasher, shardCoordinator: coord, enableEpochsHandler: source.EnableEpochsHandler,
			}, drwaOriginalSource: &providers, enableEpochsHandler: source.EnableEpochsHandler}
			expected := append([]byte(nil), hash...)
			if c.mismatch {
				expected[0] ^= 1
			}
			auth, e := processor.authenticateDRWANativeOriginal(tx, expected, process.MoveBalance, false)
			require.ErrorIs(t, e, c.want)
			require.Nil(t, auth, "no native source authorization may result")
			if c.nilAt > 0 {
				require.Equal(t, c.nilAt, dep.nilCalls)
			}
			if c.widthAt > 0 {
				require.Equal(t, c.widthAt, dep.widthCalls)
			}
		})
	}
}
