package drwa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-38, owner decision 59 (option A): the certificate frame, the third
// argument of a registration call. EXPERIMENTAL format. The known answers are
// testdata/sp2_38_certificate_frame_vectors.json, produced by the second
// implementation beside it (a script written from the format's description,
// importing no product code); this test never encodes a frame with product
// code to obtain an expectation.
func TestQualSP238CertificateFrameKnownAnswers(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "sp2_38_certificate_frame_vectors.json"))
	require.NoError(t, err)
	var vectors []struct {
		Name   string   `json:"name"`
		Fields []string `json:"fields"`
		Frame  string   `json:"frame"`
	}
	require.NoError(t, json.Unmarshal(raw, &vectors))
	require.Len(t, vectors, 3)
	reader, err := NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	require.False(t, reader.IsInterfaceNil())
	call := func(arguments ...[]byte) *vmcommon.ContractCallInput {
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{Arguments: arguments}}
	}
	id, body := []byte("intent"), []byte("body")
	for _, vector := range vectors {
		frame, decodeErr := hex.DecodeString(vector.Frame)
		require.NoError(t, decodeErr, vector.Name)
		admission, possession, independent, readErr := reader.RegistrationCertificates(call(id, body, frame))
		require.NoError(t, readErr, vector.Name)
		for i, got := range [][]byte{admission, possession, independent} {
			want, _ := hex.DecodeString(vector.Fields[i])
			require.Equal(t, want, got, "%s field %d", vector.Name, i)
		}
		// Every single-byte change of the frame is another frame or none:
		// never the same three certificates.
		for i := range frame {
			changed := bytes.Clone(frame)
			changed[i] ^= 0x01
			a, p, n, changedErr := reader.RegistrationCertificates(call(id, body, changed))
			if changedErr == nil {
				require.False(t, bytes.Equal(a, admission) && bytes.Equal(p, possession) && bytes.Equal(n, independent), "%s byte %d", vector.Name, i)
			}
		}
		// Truncated at every length, and extended by a byte: refused.
		for cut := 0; cut < len(frame); cut++ {
			_, _, _, cutErr := reader.RegistrationCertificates(call(id, body, frame[:cut]))
			require.ErrorIs(t, cutErr, ErrRegistrationIngress, "%s cut %d", vector.Name, cut)
		}
		_, _, _, longErr := reader.RegistrationCertificates(call(id, body, append(bytes.Clone(frame), 0x0a)))
		require.ErrorIs(t, longErr, ErrRegistrationIngress, vector.Name)
	}

	first, _ := hex.DecodeString(vectors[0].Frame)
	for label, input := range map[string]*vmcommon.ContractCallInput{
		"no call":                        nil,
		"two arguments":                  call(id, body),
		"four arguments":                 call(id, body, first, first),
		"an empty frame":                 call(id, body, nil),
		"two fields":                     call(id, body, []byte("\x0a\x01a\x0a\x01b")),
		"four fields":                    call(id, body, []byte("\x0a\x01a\x0a\x01b\x0a\x01c\x0a\x01d")),
		"an empty first field":           call(id, body, []byte("\x0a\x00\x0a\x01b\x0a\x01c")),
		"an empty last field":            call(id, body, []byte("\x0a\x01a\x0a\x01b\x0a\x00")),
		"another field number":           call(id, body, []byte("\x12\x01a\x0a\x01b\x0a\x01c")),
		"another wire type":              call(id, body, []byte("\x08\x01\x0a\x01b\x0a\x01c")),
		"a two-byte length for one byte": call(id, body, []byte("\x0a\x81\x00a\x0a\x01b\x0a\x01c")),
		"a length past the end":          call(id, body, []byte("\x0a\x01a\x0a\x01b\x0a\x05c")),
	} {
		a, p, n, readErr := reader.RegistrationCertificates(input)
		require.ErrorIs(t, readErr, ErrRegistrationIngress, label)
		require.Nil(t, a, label)
		require.Nil(t, p, label)
		require.Nil(t, n, label)
	}
	// The bound is the whole frame's.
	small, err := NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), len(first)-1)
	require.NoError(t, err)
	_, _, _, err = small.RegistrationCertificates(call(id, body, first))
	require.ErrorIs(t, err, ErrRegistrationIngress)
	exact, err := NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), len(first))
	require.NoError(t, err)
	_, _, _, err = exact.RegistrationCertificates(call(id, body, first))
	require.NoError(t, err)

	for label, build := range map[string]func() (*RegistrationCertificateFrame, error){
		"no marshaller": func() (*RegistrationCertificateFrame, error) {
			return NewRegistrationCertificateFrame(nil, blake2b.NewBlake2b(), 1)
		},
		"no hasher": func() (*RegistrationCertificateFrame, error) {
			return NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, nil, 1)
		},
		"no bound": func() (*RegistrationCertificateFrame, error) {
			return NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 0)
		},
	} {
		built, buildErr := build()
		require.ErrorIs(t, buildErr, ErrRegistrationIngress, label)
		require.Nil(t, built, label)
	}
	require.True(t, (*RegistrationCertificateFrame)(nil).IsInterfaceNil())
	_, _, _, err = (*RegistrationCertificateFrame)(nil).RegistrationCertificates(call(id, body, first))
	require.ErrorIs(t, err, ErrRegistrationIngress)
}
