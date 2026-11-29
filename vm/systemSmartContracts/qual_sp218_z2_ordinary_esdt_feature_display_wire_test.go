package systemSmartContracts

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
)

// The generated public-report booleans are independent data fields. Exercise
// one field at a time in detached messages, without any account, role value,
// configuration installation, operation or contract invocation.
func TestQualSP218Z2OrdinaryESDTFeatureDisplayWire(t *testing.T) {
	type metadata interface {
		Marshal() ([]byte, error)
		Unmarshal([]byte) error
		Size() int
		Equal(interface{}) bool
	}
	type version struct {
		name string
		make func() metadata
	}
	versions := []version{
		{"v1", func() metadata { return &ESDTDataV1{} }},
		{"v2", func() metadata { return &ESDTDataV2{} }},
	}

	// Independently specified protobuf tags for the public representation;
	// the two numeric report fields encode their absent values in both versions.
	before := []byte{0x6a, 1, 0, 0x72, 1, 0}
	fields := []struct {
		name   string
		wire   []byte
		after  bool
		v2Only bool
	}{
		{"Mintable", []byte{0x28, 1}, false, false},
		{"Burnable", []byte{0x30, 1}, false, false},
		{"CanPause", []byte{0x38, 1}, false, false},
		{"CanFreeze", []byte{0x40, 1}, false, false},
		{"CanWipe", []byte{0x48, 1}, false, false},
		{"Upgradable", []byte{0x50, 1}, false, false},
		{"CanChangeOwner", []byte{0x58, 1}, false, false},
		{"IsPaused", []byte{0x60, 1}, false, false},
		{"CanAddSpecialRoles", []byte{0x80, 1, 1}, true, false},
		{"NFTCreateStopped", []byte{0x88, 1, 1}, true, false},
		{"CanTransferNFTCreateRole", []byte{0x90, 1, 1}, true, false},
		{"CanCreateMultiShard", []byte{0xa8, 1, 1}, true, true},
	}
	get := func(v metadata, name string) bool {
		return reflect.ValueOf(v).MethodByName("Get" + name).Call(nil)[0].Bool()
	}

	for _, ver := range versions {
		for _, field := range fields {
			if field.v2Only && ver.name != "v2" {
				continue
			}
			t.Run(ver.name+"/"+field.name, func(t *testing.T) {
				input := ver.make()
				reflect.ValueOf(input).Elem().FieldByName(field.name).SetBool(true)
				want := append([]byte{}, before...)
				if field.after {
					want = append(want, field.wire...)
				} else {
					want = append(append([]byte{}, field.wire...), want...)
				}
				require.Equal(t, len(want), input.Size())
				wire, err := input.Marshal()
				require.NoError(t, err)
				require.Equal(t, want, wire)

				decoded := ver.make()
				require.NoError(t, decoded.Unmarshal(wire))
				require.True(t, get(decoded, field.name))
				require.True(t, input.Equal(decoded))
				defaultValue := ver.make()
				require.False(t, get(defaultValue, field.name))
				require.False(t, input.Equal(defaultValue))
				require.False(t, defaultValue.Equal(input))
				again, err := decoded.Marshal()
				require.NoError(t, err)
				require.Equal(t, want, again)

				// Nil receiver is an ordinary optional-report value.
				absent := reflect.Zero(reflect.TypeOf(input)).Interface().(metadata)
				require.False(t, get(absent, field.name))
			})
		}
	}
}
