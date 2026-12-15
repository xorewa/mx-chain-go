package core

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/smartContract/builtInFunctions"
)

type qualSP268CrawlerClassifier struct {
	token []byte
}

func (c *qualSP268CrawlerClassifier) ClassifyToken(token []byte) (bool, error) {
	return bytes.Equal(token, c.token), nil
}

func (c *qualSP268CrawlerClassifier) IsInterfaceNil() bool {
	return c == nil
}

// AR-08-Q05: bind the exact crawler selected by the candidate's loaded
// per-shard configuration and prove that its native permission does not bypass
// the registered-token admission guard. The ordinary twin is admitted to the
// unchanged native implementation; its state effects are exercised separately
// by TestQualDRWACandidateCrawlerStateEffects.
func TestQualSP268ConfiguredCrawlerCannotBypassAdmission(t *testing.T) {
	regulated := []byte("QUAL-abcdef")
	ordinary := []byte("QUAL-bcbcbc")
	for _, shard := range []uint32{0, 1, 2} {
		t.Run(fmt.Sprint(shard), func(t *testing.T) {
			args, _, _, _ := qualDRWACandidateBuiltInArgs(t, shard)
			factory, err := builtInFunctions.CreateBuiltInFunctionsFactory(args)
			require.NoError(t, err)
			args.EpochNotifier.(interface{ CheckEpoch(data.HeaderHandler) }).CheckEpoch(&block.Header{Epoch: 3, Round: 440})
			crawler, err := builtInFunctions.GetAllowedAddress(args.ShardCoordinator, args.AutomaticCrawlerAddresses)
			require.NoError(t, err)
			regulatedAdmission := drwa.NewBuiltInAdmission(&qualSP268CrawlerClassifier{token: regulated})
			ordinaryAdmission := drwa.NewBuiltInAdmission(&qualSP268CrawlerClassifier{token: regulated})

			metadata, err := args.Marshalizer.Marshal(&esdt.MetaData{Nonce: 1, Name: []byte("configured crawler")})
			require.NoError(t, err)
			arguments := map[string]func([]byte) [][]byte{
				vmcommon.ESDTAddMetadata: func(token []byte) [][]byte { return [][]byte{token, {1}, metadata} },
				vmcommon.ESDTDeleteMetadata: func(token []byte) [][]byte {
					return [][]byte{token, {1}, {1}, {1}}
				},
			}
			for _, name := range []string{vmcommon.ESDTDeleteMetadata, vmcommon.ESDTAddMetadata} {
				function, getErr := factory.BuiltInFunctionContainer().Get(name)
				require.NoError(t, getErr)
				require.True(t, function.IsActive())
				input := func(token []byte) *vmcommon.ContractCallInput {
					return &vmcommon.ContractCallInput{
						VMInput: vmcommon.VMInput{
							CallerAddr: crawler, CallValue: big.NewInt(0), GasProvided: 1_000_000,
							Arguments: arguments[name](token),
						},
						RecipientAddr: crawler,
						Function:      name,
					}
				}
				require.ErrorIs(t, regulatedAdmission.AdmitBuiltIn(function, input(regulated)), drwa.ErrRegulatedTokenOperation)
				require.NoError(t, ordinaryAdmission.AdmitBuiltIn(function, input(ordinary)))
			}
		})
	}
}

var _ drwa.TokenClassifier = (*qualSP268CrawlerClassifier)(nil)
