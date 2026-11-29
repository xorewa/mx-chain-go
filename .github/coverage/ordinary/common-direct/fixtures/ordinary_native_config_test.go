package builtInFunctions

import (
	"math"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/mock"
)

func TestQualSP218OrdinaryNativeTokenTypeRoundTrip(t *testing.T) {
	pairs := []struct{ token, stored uint32 }{
		{uint32(core.Fungible), uint32(fungible)}, {uint32(core.NonFungible), uint32(nonFungible)},
		{uint32(core.NonFungibleV2), uint32(nonFungibleV2)}, {uint32(core.MetaFungible), uint32(metaFungible)},
		{uint32(core.SemiFungible), uint32(semiFungible)}, {uint32(core.DynamicNFT), uint32(dynamicNFT)},
		{uint32(core.DynamicSFT), uint32(dynamicSFT)}, {uint32(core.DynamicMeta), uint32(dynamicMeta)},
	}
	for _, pair := range pairs {
		stored, err := convertToGlobalSettingsHandlerTokenType(pair.token)
		if err != nil || stored != pair.stored {
			t.Fatalf("token %d: stored %d, error %v", pair.token, stored, err)
		}
		token, err := convertToESDTTokenType(stored)
		if err != nil || token != pair.token {
			t.Fatalf("stored %d: token %d, error %v", stored, token, err)
		}
	}
	if token, err := convertToESDTTokenType(uint32(notSet)); token != 0 || err != ErrTypeNotSetInsideGlobalSettingsHandler {
		t.Fatalf("legacy unset: %d, %v", token, err)
	}
	if value, err := convertToESDTTokenType(math.MaxUint32); value != math.MaxUint32 || err == nil {
		t.Fatalf("unknown stored enum: %d, %v", value, err)
	}
	if value, err := convertToGlobalSettingsHandlerTokenType(math.MaxUint32); value != math.MaxUint32 || err == nil {
		t.Fatalf("unknown token enum: %d, %v", value, err)
	}
}

func TestQualSP218OrdinaryNativeGasConfigUpdates(t *testing.T) {
	cost := &vmcommon.GasCost{BuiltInCost: vmcommon.BuiltInCost{ESDTBurn: 11, ESDTTransfer: 12, ESDTLocalMint: 13, ESDTLocalBurn: 14, ESDTNFTRecreate: 15, ESDTNFTUpdate: 16, ESDTModifyCreator: 17, ESDTModifyRoyalties: 18, ESDTNFTSetNewURIs: 19}, BaseOperationCost: vmcommon.BaseOperationCost{StorePerByte: 21, DataCopyPerByte: 22}}
	burn, transfer, mint, localBurn := &esdtBurn{}, &esdtTransfer{}, &esdtLocalMint{}, &esdtLocalBurn{}
	recreate, update, creator, royalties, uris := &esdtMetaDataRecreate{}, &esdtMetaDataUpdate{}, &esdtModifyCreator{}, &esdtModifyRoyalties{}, &esdtSetNewURIs{}
	cases := []struct {
		label  string
		setter interface{ SetNewGasConfig(*vmcommon.GasCost) }
		actual *uint64
		want   uint64
	}{
		{"burn", burn, &burn.funcGasCost, 11}, {"transfer", transfer, &transfer.funcGasCost, 12},
		{"mint", mint, &mint.funcGasCost, 13}, {"local burn", localBurn, &localBurn.funcGasCost, 14},
		{"recreate", recreate, &recreate.funcGasCost, 15}, {"update", update, &update.funcGasCost, 16},
		{"creator", creator, &creator.funcGasCost, 17}, {"royalties", royalties, &royalties.funcGasCost, 18},
		{"uris", uris, &uris.funcGasCost, 19},
	}
	for _, c := range cases {
		c.setter.SetNewGasConfig(nil)
		if *c.actual != 0 {
			t.Fatalf("%s nil initialization", c.label)
		}
		c.setter.SetNewGasConfig(cost)
		if *c.actual != c.want {
			t.Fatalf("%s gas: got %d want %d", c.label, *c.actual, c.want)
		}
		c.setter.SetNewGasConfig(nil)
		if *c.actual != c.want {
			t.Fatalf("%s nil update changed price", c.label)
		}
	}
	if recreate.gasConfig != cost.BaseOperationCost || update.gasConfig != cost.BaseOperationCost || uris.gasConfig != cost.BaseOperationCost {
		t.Fatal("ordinary metadata byte costs were not copied")
	}
}

func TestQualSP218OrdinaryNativeOptionalHolders(t *testing.T) {
	cases := []struct {
		nilValue, value interface{ IsInterfaceNil() bool }
	}{
		{(*esdtFreezeWipe)(nil), &esdtFreezeWipe{}}, {(*esdtMetaDataRecreate)(nil), &esdtMetaDataRecreate{}},
		{(*esdtMetaDataUpdate)(nil), &esdtMetaDataUpdate{}}, {(*esdtModifyCreator)(nil), &esdtModifyCreator{}},
		{(*esdtModifyRoyalties)(nil), &esdtModifyRoyalties{}}, {(*esdtRoles)(nil), &esdtRoles{}},
		{(*esdtSetNewURIs)(nil), &esdtSetNewURIs{}}, {(*esdtSetTokenType)(nil), &esdtSetTokenType{}},
		{(*esdtLocalBurn)(nil), &esdtLocalBurn{}}, {(*esdtLocalMint)(nil), &esdtLocalMint{}},
	}
	for _, c := range cases {
		if !c.nilValue.IsInterfaceNil() || c.value.IsInterfaceNil() {
			t.Fatalf("ordinary holder nil contract: %T", c.value)
		}
	}
}

func TestQualSP218OrdinaryNativeMetadataVersionWire(t *testing.T) {
	codec := &marshal.GogoProtoMarshalizer{}
	legacy := &mock.EnableEpochsHandlerStub{}
	current := &mock.EnableEpochsHandlerStub{IsFlagEnabledCalled: func(flag core.EnableEpochFlag) bool { return flag == DynamicEsdtFlag }}
	want := &esdt.MetaDataVersion{URIs: 50}
	encoded, err := codec.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, reserved := range [][]byte{nil, {0}, {1}} {
		version, present, err := getMetaDataVersion(&esdt.ESDigitalToken{Reserved: reserved}, current, codec)
		if err != nil || present || version == nil || version.URIs != 0 {
			t.Fatalf("legacy version: %v, %t, %v", version, present, err)
		}
	}
	version, present, err := getMetaDataVersion(&esdt.ESDigitalToken{Reserved: encoded}, legacy, codec)
	if err != nil || present || version == nil || version.URIs != 0 {
		t.Fatalf("legacy edition: %v, %t, %v", version, present, err)
	}
	version, present, err = getMetaDataVersion(&esdt.ESDigitalToken{Reserved: encoded}, current, codec)
	if err != nil || !present || version == nil || version.URIs != want.URIs {
		t.Fatalf("current edition: %v, %t, %v", version, present, err)
	}
}

func TestQualSP218OrdinaryNativeLegacyMetadataMigration(t *testing.T) {
	codec := &marshal.GogoProtoMarshalizer{}
	legacy := &mock.EnableEpochsHandlerStub{}
	current := &mock.EnableEpochsHandlerStub{IsFlagEnabledCalled: func(flag core.EnableEpochFlag) bool { return flag == FixOldTokenLiquidityFlag }}
	storage := &esdtDataStorage{marshaller: codec, enableEpochsHandler: legacy}
	data := &esdt.ESDigitalToken{Reserved: []byte{1}}
	if err := storage.setReservedToNilForOldToken(data, nil, []byte("ordinary")); err != nil || len(data.Reserved) != 1 {
		t.Fatalf("pre-migration metadata: %v, %v", data.Reserved, err)
	}
	storage.enableEpochsHandler = current
	for _, tc := range []struct {
		name         string
		metadata     *esdt.MetaData
		wantReserved int
	}{
		{"old-representation", &esdt.MetaData{Nonce: 1, Name: []byte("ordinary")}, 0},
		{"new-representation", nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := codec.Marshal(&esdt.ESDigitalToken{Type: uint32(core.NonFungible), TokenMetaData: tc.metadata, Properties: []byte{0}})
			if err != nil {
				t.Fatal(err)
			}
			account := mock.NewAccountWrapMock([]byte("ordinary"))
			account.RetrieveValueCalled = func(key []byte) ([]byte, uint32, error) {
				if string(key) != "ordinary-token" {
					t.Fatalf("unexpected lookup %q", key)
				}
				return encoded, 0, nil
			}
			system := &esdt.ESDigitalToken{Reserved: []byte{1}}
			if err := storage.setReservedToNilForOldToken(system, account, []byte("ordinary-token")); err != nil || len(system.Reserved) != tc.wantReserved {
				t.Fatalf("migration: %v, %v", system.Reserved, err)
			}
		})
	}
}

func TestQualSP218OrdinaryNativeNFTTypeLookup(t *testing.T) {
	c := &esdtNFTCreate{enableEpochsHandler: &mock.EnableEpochsHandlerStub{}}
	token := []byte("ORDINARY")
	if actual, err := c.getTokenType(token); err != nil || actual != uint32(core.NonFungible) {
		t.Fatalf("legacy type: %d, %v", actual, err)
	}
	c.enableEpochsHandler = &mock.EnableEpochsHandlerStub{IsFlagEnabledCalled: func(flag core.EnableEpochFlag) bool { return flag == DynamicEsdtFlag }}
	c.globalSettingsHandler = &mock.GlobalSettingsHandlerStub{GetTokenTypeCalled: func(key []byte) (uint32, error) {
		if string(key) != baseESDTKeyPrefix+string(token) {
			t.Fatalf("wrong token key: %q", key)
		}
		return uint32(core.SemiFungible), nil
	}}
	if actual, err := c.getTokenType(token); err != nil || actual != uint32(core.SemiFungible) {
		t.Fatalf("configured type: %d, %v", actual, err)
	}
}

func TestQualSP218OrdinaryNativeBurnConstructorArguments(t *testing.T) {
	codec := &marshal.GogoProtoMarshalizer{}
	settings := &mock.GlobalSettingsHandlerStub{}
	flags := &mock.EnableEpochsHandlerStub{}
	if value, err := NewESDTBurnFunc(7, codec, settings, nil); value != nil || err != ErrNilEnableEpochsHandler {
		t.Fatalf("missing flags: %v, %v", value, err)
	}
	if value, err := NewESDTBurnFunc(7, nil, settings, flags); value != nil || err != ErrNilMarshalizer {
		t.Fatalf("missing marshalizer: %v, %v", value, err)
	}
	if value, err := NewESDTBurnFunc(7, codec, settings, flags); err != nil || value == nil || value.funcGasCost != 7 {
		t.Fatalf("ordinary construction: %v, %v", value, err)
	}
}
