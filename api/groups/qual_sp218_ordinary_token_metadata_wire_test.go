package groups

import (
	"encoding/json"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/stretchr/testify/require"
)

// Compare the ordinary token-list response representation using supplied
// display metadata only. No account, token operation or request is performed.
func TestQualSP218OrdinaryTokenMetadataWire(t *testing.T) {
	t.Run("zero balance and absent optional fields", func(t *testing.T) {
		dto := buildTokenDataApiResponse("DISPLAY-abcdef", &esdt.ESDigitalToken{
			Type: uint32(core.Fungible), Value: big.NewInt(0),
		})
		wire, err := json.Marshal(dto)
		require.NoError(t, err)
		require.JSONEq(t, `{"tokenIdentifier":"DISPLAY-abcdef","balance":"0","type":"FungibleESDT"}`, string(wire))
	})

	t.Run("exact balance text and ordered metadata", func(t *testing.T) {
		value, ok := new(big.Int).SetString("9007199254740993", 10)
		require.True(t, ok)
		dto := buildTokenDataApiResponse("ALBUM-abcdef-07", &esdt.ESDigitalToken{
			Type: uint32(core.SemiFungible), Value: value,
			TokenMetaData: &esdt.MetaData{
				Name: []byte("Café"), Nonce: 7, Creator: []byte("Artist"),
				Royalties: 250, Hash: []byte("art"),
				URIs:       [][]byte{[]byte("first"), []byte("second"), []byte("first")},
				Attributes: []byte("blue"),
			},
		})
		wire, err := json.Marshal(dto)
		require.NoError(t, err)
		require.JSONEq(t, `{
			"tokenIdentifier":"ALBUM-abcdef-07",
			"balance":"9007199254740993",
			"type":"SemiFungibleESDT",
			"name":"Café","nonce":7,"creator":"Artist","royalties":"250",
			"hash":"YXJ0","uris":["Zmlyc3Q=","c2Vjb25k","Zmlyc3Q="],
			"attributes":"Ymx1ZQ=="
		}`, string(wire))
		// Verify the source-owner declarations against the actual address DTO
		// tags and the already independently asserted ordinary output.
		var object map[string]any
		require.NoError(t, json.Unmarshal(wire, &object))
		for _, field := range esdtmetadata.Representations() {
			actual, ok := reflect.TypeOf(ESDTNFTTokenData{}).FieldByName(string(field.Field))
			require.True(t, ok)
			tag := strings.Split(actual.Tag.Get("json"), ",")
			require.Equal(t, field.JSON.Name, tag[0])
			require.Equal(t, field.JSON.OmitEmpty, len(tag) == 2 && tag[1] == "omitempty")
			if field.JSON.Encoding == "base64-string-array" {
				require.True(t, field.JSON.NullableElements)
				require.IsType(t, []any{}, object[field.JSON.Name])
			} else {
				require.False(t, field.JSON.NullableElements)
				require.IsType(t, "", object[field.JSON.Name])
			}
		}
	})
	t.Run("ordinary nil and empty URI entries preserve JSON representation", func(t *testing.T) {
		dto := buildTokenDataApiResponse("ALBUM-abcdef-07", &esdt.ESDigitalToken{
			Type: uint32(core.SemiFungible), Value: big.NewInt(1),
			TokenMetaData: &esdt.MetaData{Nonce: 7, URIs: [][]byte{nil, {}, []byte("x")}},
		})
		wire, err := json.Marshal(dto)
		require.NoError(t, err)
		require.JSONEq(t, `{"tokenIdentifier":"ALBUM-abcdef-07","balance":"1","type":"SemiFungibleESDT","nonce":7,"royalties":"0","uris":[null,"","eA=="]}`, string(wire))
	})

}
