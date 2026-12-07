package drwa

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

// Owner204 exact layout-only KATs. One-byte ASCII labels are deliberately
// not real addresses, discriminators, identities, certificate bodies or
// proofs. No source-state hash, signature or admitting native payload is
// constructed by this test. The production decoders must refuse them.
func TestQualF6Owner204InertPhysicalLayouts(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	codec := sp238Gate(t, store).codec
	frame := func(fields ...[]byte) []byte {
		raw, err := codec.frameBatch(true, fields...)
		require.NoError(t, err)
		return raw
	}
	labels := func(n int, start byte) [][]byte {
		out := make([][]byte, n)
		for i := range out {
			out[i] = []byte{start + byte(i)}
		}
		return out
	}
	kat := func(name, expected string, fields ...[]byte) []byte {
		want, err := hex.DecodeString(expected)
		require.NoError(t, err)
		raw := frame(fields...)
		require.Equal(t, want, raw, name)
		got, err := codec.unframeBatch(true, raw, len(fields))
		require.NoError(t, err, name)
		for i := range fields {
			require.Equal(t, string(fields[i]), string(got[i]), name)
		}
		return raw
	}
	kat("B(ASCII A, O, ASCII B)", "0a01410a000a0142", []byte("A"), nil, []byte("B"))
	kat("B(B(ASCII A), B(ASCII B))", "0a030a01410a030a0142", frame([]byte("A")), frame([]byte("B")))
	kat("B(U8(1), U32(1), U64(1))", "0a01010a04000000010a080000000000000001", []byte{1}, directFTU32(1), certificateNumber(1))
	kat("B(ASCII X, B(ASCII Y, O))", "0a01580a050a01590a00", []byte("X"), frame([]byte("Y"), nil))
	kat("Normalized 10-slot shape, A through J", "0a01410a01420a01430a01440a01450a01460a01470a01480a01490a014a", labels(10, 'A')...)
	kat("Associated eight-slot shape, A through H", "0a01410a01420a01430a01440a01450a01460a01470a0148", labels(8, 'A')...)
	kat("Pair of inert three-slot envelopes", "0a090a01410a01420a01430a090a01440a01450a0146", frame(labels(3, 'A')...), frame(labels(3, 'D')...))
	origin := kat("Origin", "0a01410a01420a01430a01440a01450a0146", labels(6, 'A')...)
	terminal := kat("Terminal", "0a01410a00", []byte("A"), nil)
	o := labels(13, 'A')
	o[6], o[10], o[11] = origin, terminal, nil
	open := kat("OpenEffect layout", "0a01410a01420a01430a01440a01450a01460a120a01410a01420a01430a01440a01450a01460a01480a01490a014a0a050a01410a000a000a014d", o...)
	c := labels(21, 'A')
	c[4], c[9], c[14], c[20] = origin, nil, nil, nil
	context := kat("Context layout", "0a01410a01420a01430a01440a120a01410a01420a01430a01440a01450a01460a01460a01470a01480a01490a000a014b0a014c0a014d0a014e0a000a01500a01510a01520a01530a01540a00", c...)
	r := labels(8, 'A')
	r[3], r[4] = nil, nil
	roles := kat("Role observations", "0a01410a01420a01430a000a000a01460a01470a0148", r...)
	funding := kat("Funding association", "0a01410a01420a01430a0144", labels(4, 'A')...)
	s := labels(8, 'A')
	s[2], s[3], s[5], s[6] = open, context, roles, funding
	source := kat("Associated source layout", "0a01410a01420a3b0a01410a01420a01430a01440a01450a01460a120a01410a01420a01430a01440a01450a01460a01480a01490a014a0a050a01410a000a000a014d0a4d0a01410a01420a01430a01440a120a01410a01420a01430a01440a01450a01460a01460a01470a01480a01490a000a014b0a014c0a014d0a014e0a000a01500a01510a01520a01530a01540a000a01450a160a01410a01420a01430a000a000a01460a01470a01480a0c0a01410a01420a01430a01440a0148", s...)
	destination := kat("Destination identity layout", "0a01410a01420a01430a01440a0145", labels(5, 'A')...)
	st := labels(7, 'A')
	st[4] = destination
	kat("Settlement layout", "0a01410a01420a01430a01440a0f0a01410a01420a01430a01440a01450a01460a0147", st...)
	rf := labels(8, 'A')
	rf[4], rf[6] = destination, nil
	kat("Refund layout", "0a01410a01420a01430a01440a0f0a01410a01420a01430a01440a01450a01460a000a0148", rf...)
	b := labels(19, 'A')
	b[18] = frame([]byte("A"), []byte("B"))
	body := kat("P05 19-slot layout", "0a01410a01420a01430a01440a01450a01460a01470a01480a01490a014a0a014b0a014c0a014d0a014e0a014f0a01500a01510a01520a060a01410a0142", b...)
	cert := labels(17, 'A')
	cert[6] = frame([]byte("A"))
	certificate := kat("Certificate 17-slot layout", "0a01410a01420a01430a01440a01450a01460a030a01410a01480a01490a014a0a014b0a014c0a014d0a014e0a014f0a01500a0151", cert...)
	second := labels(17, 'A')
	second[4], second[6] = []byte("Z"), frame([]byte("B"))
	pa := frame(certificate, frame([]byte("I")), nil)
	sa := frame(frame(second...), frame([]byte("J")), nil)
	envelopes := kat("Two-envelope layout", "0a3e0a350a01410a01420a01430a01440a01450a01460a030a01410a01480a01490a014a0a014b0a014c0a014d0a014e0a014f0a01500a01510a030a01490a000a3e0a350a01410a01420a01430a01440a015a0a01460a030a01420a01480a01490a014a0a014b0a014c0a014d0a014e0a014f0a01500a01510a030a014a0a00", pa, sa)
	kat("Two-argument layout", "0a3e0a01410a01420a01430a01440a01450a01460a01470a01480a01490a014a0a014b0a014c0a014d0a014e0a014f0a01500a01510a01520a060a01410a01420a80010a3e0a350a01410a01420a01430a01440a01450a01460a030a01410a01480a01490a014a0a014b0a014c0a014d0a014e0a014f0a01500a01510a030a01490a000a3e0a350a01410a01420a01430a01440a015a0a01460a030a01420a01480a01490a014a0a014b0a014c0a014d0a014e0a014f0a01500a01510a030a014a0a00", body, envelopes)

	_, err := decodeDirectFTSourceRecord(codec, []byte("inert"), source, directFTRecordLimits{recordBytes: 4096, amountBytes: 16})
	require.Error(t, err)
	_, err = decodeDirectFTSourceRecord(codec, []byte("inert"), source, directFTRecordLimits{})
	require.Error(t, err)
	_, err = decodeFirstSupplyPhysical(codec, [][]byte{body, envelopes}, initialSupplyPhysicalLimits{recordBytes: 4096, amountBytes: 16, certificateBytes: 1024, members: 5, argumentBytes: 8192})
	require.Error(t, err)
	_, err = decodeFirstSupplyPhysical(codec, [][]byte{body, envelopes}, initialSupplyPhysicalLimits{})
	require.Error(t, err)
}
