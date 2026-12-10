package core

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// Check the retained artifact's JSON representation only, without resolving
// any of its entries or exercising any of the product paths it describes.
func TestQualSP268InventoryJSONIntegrity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testscommon", "testdata", "drwa", "t10", "inventory_01.json"))
	require.NoError(t, err)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var readValue func() interface{}
	readValue = func() interface{} {
		token, err := dec.Token()
		require.NoError(t, err)
		switch token {
		case json.Delim('{'):
			object := make(map[string]interface{})
			for dec.More() {
				next, err := dec.Token()
				require.NoError(t, err)
				key, ok := next.(string)
				require.True(t, ok)
				_, duplicate := object[key]
				require.False(t, duplicate, "duplicate JSON object member")
				object[key] = readValue()
			}
			end, err := dec.Token()
			require.NoError(t, err)
			require.Equal(t, json.Delim('}'), end)
			return object
		case json.Delim('['):
			array := make([]interface{}, 0)
			for dec.More() {
				array = append(array, readValue())
			}
			end, err := dec.Token()
			require.NoError(t, err)
			require.Equal(t, json.Delim(']'), end)
			return array
		default:
			return token
		}
	}
	decoded := readValue()
	_, err = dec.Token()
	require.ErrorIs(t, err, io.EOF)
	var roundTrip interface{}
	ordinaryDecoder := json.NewDecoder(bytes.NewReader(raw))
	ordinaryDecoder.UseNumber()
	require.NoError(t, ordinaryDecoder.Decode(&roundTrip))
	require.Equal(t, roundTrip, decoded)
	canonical, err := json.Marshal(decoded)
	require.NoError(t, err)
	reloaded := json.NewDecoder(bytes.NewReader(canonical))
	reloaded.UseNumber()
	var second interface{}
	require.NoError(t, reloaded.Decode(&second))
	require.Equal(t, decoded, second)
}
