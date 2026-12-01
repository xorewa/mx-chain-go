package systemSmartContracts

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The ordinary token registry's current reader must preserve the stored
// counters, owner, properties and roles of a legacy fungible-token record
// and a current collection record. Use the actual persisted Protobuf encoding
// (no JSON/mock serialization) and verify read-only contract view results.
func TestQualF3StdTokenRegistryStorageCompatibility(t *testing.T) {
	owner, roleHolder := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)
	fungible := &ESDTDataV1{
		OwnerAddress: owner, TokenName: []byte("Legacy"), TickerName: []byte("LEGACY"),
		TokenType: []byte(core.FungibleESDT), Mintable: true, Burnable: true,
		CanPause: true, CanFreeze: true, CanWipe: true, Upgradable: true, CanChangeOwner: true,
		IsPaused: true, MintedValue: new(big.Int).Lsh(big.NewInt(1), 80), BurntValue: big.NewInt(257),
		NumDecimals: 18, CanAddSpecialRoles: true, NumWiped: 2,
		SpecialRoles: []*ESDTRoles{{Address: roleHolder, Roles: [][]byte{[]byte(core.ESDTRoleLocalMint), []byte(core.ESDTRoleLocalBurn)}}},
	}
	collection := &ESDTDataV2{
		OwnerAddress: owner, TokenName: []byte("Collection"), TickerName: []byte("COLLECT"),
		TokenType: []byte(core.NonFungibleESDT), MintedValue: big.NewInt(0), BurntValue: big.NewInt(0),
		CanPause: true, CanFreeze: true, CanWipe: true, Upgradable: true, CanChangeOwner: true,
		CanAddSpecialRoles: true, CanTransferNFTCreateRole: true, CanCreateMultiShard: true,
		SpecialRoles: []*ESDTRoles{{Address: roleHolder, Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate)}}},
	}
	codec := &marshal.GogoProtoMarshalizer{}
	for _, tc := range []struct {
		name, id   string
		original   interface{}
		want       *ESDTDataV2
		properties []string
	}{
		{"legacy fungible", "LEGACY-abcdef", fungible, &ESDTDataV2{
			OwnerAddress: owner, TokenName: fungible.TokenName, TickerName: fungible.TickerName, TokenType: fungible.TokenType,
			Mintable: true, Burnable: true, CanPause: true, CanFreeze: true, CanWipe: true, Upgradable: true,
			CanChangeOwner: true, IsPaused: true, MintedValue: fungible.MintedValue, BurntValue: fungible.BurntValue,
			NumDecimals: 18, CanAddSpecialRoles: true, NumWiped: 2, SpecialRoles: fungible.SpecialRoles,
		}, []string{"NumDecimals-18", "IsPaused-true", "CanUpgrade-true", "CanMint-true", "CanBurn-true", "CanChangeOwner-true", "CanPause-true", "CanFreeze-true", "CanWipe-true", "CanAddSpecialRoles-true", "CanTransferNFTCreateRole-false", "NFTCreateStopped-false", "NumWiped-2"}},
		{"current collection", "COLLECT-abcdef", collection, collection,
			[]string{"NumDecimals-0", "IsPaused-false", "CanUpgrade-true", "CanMint-false", "CanBurn-false", "CanChangeOwner-true", "CanPause-true", "CanFreeze-true", "CanWipe-true", "CanAddSpecialRoles-true", "CanTransferNFTCreateRole-true", "NFTCreateStopped-false", "NumWiped-0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockArgumentsForESDT()
			eei := createDefaultEei()
			args.Eei, args.Marshalizer = eei, codec
			args.GasCost.MetaChainSystemSCsCost.ESDTOperations = 10
			contract, err := NewESDTSmartContract(args)
			require.NoError(t, err)
			raw, err := codec.Marshal(tc.original)
			require.NoError(t, err)
			eei.SetStorage([]byte(tc.id), raw)
			actual, err := contract.getExistingToken([]byte(tc.id))
			require.NoError(t, err)
			require.Equal(t, tc.want, actual)
			eei.SetGasProvided(10)
			input := getDefaultVmInputForFunc("getTokenProperties", [][]byte{[]byte(tc.id)})
			input.CallValue = big.NewInt(0)
			require.Equal(t, vmcommon.Ok, contract.Execute(input))
			want := [][]byte{tc.want.TokenName, tc.want.TokenType, owner, []byte(tc.want.MintedValue.String()), []byte(tc.want.BurntValue.String())}
			for _, p := range tc.properties {
				want = append(want, []byte(p))
			}
			require.Equal(t, want, eei.output)
			require.Equal(t, raw, eei.GetStorage([]byte(tc.id)))
			// Legacy decoding of the stored current schema is supported for
			// shared display fields; it must not infer or enact new roles.
			var legacy ESDTDataV1
			require.NoError(t, codec.Unmarshal(&legacy, raw))
			require.Equal(t, actual.OwnerAddress, legacy.OwnerAddress)
			require.Equal(t, actual.MintedValue, legacy.MintedValue)
			require.Equal(t, actual.BurntValue, legacy.BurntValue)
			require.Equal(t, actual.SpecialRoles, legacy.SpecialRoles)
		})
	}
}

// The issued token is saved only after encoding; when a normal registry
// serializer is unavailable, the issuance operation reports its actual error.
func TestQualF3StdTokenIssuanceStorageUnavailable(t *testing.T) {
	unavailable := errors.New("ordinary token registry unavailable")
	for _, method := range []string{"issue", "registerAndSetAllRoles", "registerAndSetAllRolesDynamic"} {
		t.Run(method, func(t *testing.T) {
			args := createMockArgumentsForESDT()
			eei := createDefaultEei()
			args.Eei = eei
			args.EnableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub).AddActiveFlags(common.DynamicESDTFlag)
			codec := &marshal.GogoProtoMarshalizer{}
			writes := 0
			args.Marshalizer = &mock.MarshalizerStub{
				MarshalCalled: func(obj interface{}) ([]byte, error) {
					if record, ok := obj.(*ESDTDataV2); ok {
						writes++
						require.Equal(t, []byte("SampleToken"), record.TokenName)
						require.Equal(t, []byte("SAMPLE"), record.TickerName)
						require.Zero(t, record.BurntValue.Sign())
						return nil, unavailable
					}
					return codec.Marshal(obj)
				},
				UnmarshalCalled: codec.Unmarshal,
			}
			contract, err := NewESDTSmartContract(args)
			require.NoError(t, err)
			arguments := [][]byte{[]byte("SampleToken"), []byte("SAMPLE"), {25}, {6}}
			if method != "issue" {
				arguments = [][]byte{[]byte("SampleToken"), []byte("SAMPLE"), []byte("META"), {6}}
			}
			input := getDefaultVmInputForFunc(method, arguments)
			input.CallValue = big.NewInt(1000)
			eei.SetGasProvided(1000)
			require.Equal(t, vmcommon.UserError, contract.Execute(input))
			require.Contains(t, eei.returnMessage, unavailable.Error())
			require.Equal(t, 1, writes)
			require.Empty(t, eei.output)
		})
	}
}

// Current ordinary fungible issuance requires positive supply. Refusal must
// not issue an identifier or a success event or write a token record.
func TestQualF3StdZeroInitialSupply(t *testing.T) {
	args := createMockArgumentsForESDT()
	eei := createDefaultEei()
	args.Eei = eei
	codec := &marshal.GogoProtoMarshalizer{}
	writes := 0
	args.Marshalizer = &mock.MarshalizerStub{
		MarshalCalled: func(obj interface{}) ([]byte, error) {
			writes++
			return codec.Marshal(obj)
		},
		UnmarshalCalled: codec.Unmarshal,
	}
	contract, err := NewESDTSmartContract(args)
	require.NoError(t, err)
	input := getDefaultVmInputForFunc("issue", [][]byte{[]byte("SampleToken"), []byte("SAMPLE"), {}, {6}})
	input.CallValue = big.NewInt(1000)
	eei.SetGasProvided(1000)
	require.Equal(t, vmcommon.UserError, contract.Execute(input))
	require.Contains(t, eei.returnMessage, "initial supply")
	require.Empty(t, eei.output)
	require.Empty(t, eei.logs)
	require.Zero(t, writes)
}

// The normal owner of an ordinary token can request a property update.
// A temporary registry write failure returns the original error and keeps
// the existing serialized owner, counters and capabilities intact.
func TestQualF3StdTokenPropertyPersistenceUnavailable(t *testing.T) {
	owner := bytes.Repeat([]byte{9}, 32)
	token := []byte("SAMPLE-abcdef")
	failure := errors.New("ordinary registry write unavailable")
	args := createMockArgumentsForESDT()
	eei := createDefaultEei()
	args.Eei = eei
	codec := &marshal.GogoProtoMarshalizer{}
	initial := &ESDTDataV2{OwnerAddress: owner, TokenName: []byte("Sample"), TickerName: []byte("SAMPLE"),
		TokenType: []byte(core.FungibleESDT), Upgradable: true, MintedValue: big.NewInt(100), BurntValue: big.NewInt(7)}
	raw, err := codec.Marshal(initial)
	require.NoError(t, err)
	eei.SetStorage(token, raw)
	writes := 0
	args.Marshalizer = &mock.MarshalizerStub{
		MarshalCalled: func(obj interface{}) ([]byte, error) {
			record, ok := obj.(*ESDTDataV2)
			require.True(t, ok)
			require.Equal(t, owner, record.OwnerAddress)
			require.Equal(t, big.NewInt(100), record.MintedValue)
			require.Equal(t, big.NewInt(7), record.BurntValue)
			require.True(t, record.CanPause)
			writes++
			return nil, failure
		},
		UnmarshalCalled: codec.Unmarshal,
	}
	contract, err := NewESDTSmartContract(args)
	require.NoError(t, err)
	input := getDefaultVmInputForFunc("controlChanges", [][]byte{token, []byte(canPause), boolToSlice(true)})
	input.CallerAddr = owner
	input.CallValue = big.NewInt(0)
	eei.SetGasProvided(1000)
	require.Equal(t, vmcommon.UserError, contract.Execute(input))
	require.Contains(t, eei.returnMessage, failure.Error())
	require.Equal(t, 1, writes)
	require.Equal(t, raw, eei.GetStorage(token))
	require.Empty(t, eei.output)
}
