package systemSmartContracts

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Collections start with no minted or burned instances. Their type and
// owner are read back from the persisted token record and issuance event.
func TestQualF4StdOrdinaryCollectionRegistration(t *testing.T) {
	for _, tc := range []struct {
		name, method, kind string
		dynamic            bool
	}{
		{"legacy-nft", "issueNonFungible", core.NonFungibleESDT, false},
		{"current-nft", "issueNonFungible", core.NonFungibleESDTv2, true},
		{"sft", "issueSemiFungible", core.SemiFungibleESDT, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockArgumentsForESDT()
			eei := createDefaultEei()
			args.Eei = eei
			if tc.dynamic {
				args.EnableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub).AddActiveFlags(common.DynamicESDTFlag)
			}
			contract, err := NewESDTSmartContract(args)
			require.NoError(t, err)
			eei.SetGasProvided(1000)
			in := getDefaultVmInputForFunc(tc.method, [][]byte{[]byte("SampleCollection"), []byte("SAMPLE"), []byte(canPause), boolToSlice(true)})
			in.CallValue = big.NewInt(1000)
			require.Equal(t, vmcommon.Ok, contract.Execute(in), eei.returnMessage)
			require.Len(t, eei.output, 1)
			id := eei.output[0]
			require.Regexp(t, "^SAMPLE-[a-f0-9]{6}$", string(id))
			var stored ESDTDataV2
			require.NoError(t, args.Marshalizer.Unmarshal(&stored, eei.GetStorage(id)))
			require.Equal(t, []byte(tc.kind), stored.TokenType)
			require.Equal(t, in.CallerAddr, stored.OwnerAddress)
			require.Equal(t, in.Arguments[0], stored.TokenName)
			require.Equal(t, in.Arguments[1], stored.TickerName)
			require.True(t, stored.CanPause)
			require.Zero(t, stored.MintedValue.Sign())
			require.Zero(t, stored.BurntValue.Sign())
			require.Zero(t, stored.NumDecimals)
			require.NotEmpty(t, eei.logs)
			event := eei.logs[len(eei.logs)-1]
			require.Equal(t, []byte(tc.method), event.Identifier)
			require.Equal(t, in.CallerAddr, event.Address)
			require.Equal(t, [][]byte{id, in.Arguments[0], in.Arguments[1], []byte(tc.kind), big.NewInt(0).Bytes()}, event.Topics)
		})
	}
}

// Rejected issuance must not create a collection identifier or emit an
// issuance event; stored configuration is not modified by rejected calls.
func TestQualF4StdOrdinaryCollectionRegistrationRefusals(t *testing.T) {
	for _, method := range []string{"issueNonFungible", "issueSemiFungible"} {
		for _, tc := range []struct {
			name     string
			args     [][]byte
			fee, gas uint64
			code     vmcommon.ReturnCode
			message  string
		}{
			{"gas", [][]byte{[]byte("Sample"), []byte("SAMPLE")}, 1000, 0, vmcommon.OutOfGas, "not enough gas"},
			{"no-name", nil, 1000, 1000, vmcommon.UserError, "not enough arguments"},
			{"short-name", [][]byte{[]byte("X"), []byte("SAMPLE")}, 1000, 1000, vmcommon.FunctionWrongSignature, "token name length not in parameters"},
			{"fee", [][]byte{[]byte("Sample"), []byte("SAMPLE")}, 999, 1000, vmcommon.OutOfFunds, "callValue not equals with baseIssuingCost"},
			{"no-ticker", [][]byte{[]byte("Sample")}, 1000, 1000, vmcommon.UserError, "not enough arguments"},
			{"invalid-ticker", [][]byte{[]byte("Sample"), []byte("lower")}, 1000, 1000, vmcommon.UserError, "ticker name is not valid"},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				args := createMockArgumentsForESDT()
				eei := createDefaultEei()
				args.Eei = eei
				contract, err := NewESDTSmartContract(args)
				require.NoError(t, err)
				config := &ESDTConfig{OwnerAddress: []byte("owner"), BaseIssuingCost: big.NewInt(1000), MinTokenNameLength: 3, MaxTokenNameLength: 30}
				raw, err := args.Marshalizer.Marshal(config)
				require.NoError(t, err)
				eei.SetStorage([]byte(configKeyPrefix), raw)
				eei.SetGasProvided(tc.gas)
				in := getDefaultVmInputForFunc(method, tc.args)
				in.CallValue = new(big.Int).SetUint64(tc.fee)
				require.Equal(t, tc.code, contract.Execute(in), eei.returnMessage)
				require.Contains(t, eei.returnMessage, tc.message)
				require.Empty(t, eei.output)
				require.Empty(t, eei.logs)
				require.Equal(t, raw, eei.GetStorage([]byte(configKeyPrefix)))
			})
		}
	}
}
