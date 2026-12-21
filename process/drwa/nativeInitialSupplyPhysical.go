package drwa

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Owner204 selects only the first FT P05 structure. Resource limits must be
// supplied independently by the actual admitted owner, never by arguments.
type initialSupplyPhysicalLimits struct {
	recordBytes, amountBytes, certificateBytes, members, argumentBytes int
}

func boundedInitialSupplyCodec(codec *registrationRecords, limits initialSupplyPhysicalLimits) (*registrationRecords, error) {
	if codec == nil || limits.recordBytes <= 0 || limits.amountBytes <= 0 ||
		limits.certificateBytes <= 0 || limits.members <= 0 || limits.argumentBytes <= 0 ||
		limits.amountBytes > limits.recordBytes || limits.certificateBytes > limits.recordBytes {
		return nil, errSupplyAccounting
	}
	bounded := *codec
	bounded.maxBytes = limits.recordBytes
	return &bounded, nil
}

// decodeFirstSupplyPhysical accepts the exact existing P05 body and the
// approved PA/SA pair as structural data, never as competent authorization.
// Other supply classes remain outside the admitted physical model.
func decodeFirstSupplyPhysical(codec *registrationRecords, args [][]byte, limits initialSupplyPhysicalLimits) (nativeInitialSupply, error) {
	var none nativeInitialSupply
	bounded, err := boundedInitialSupplyCodec(codec, limits)
	if err != nil || len(args) != 2 || len(args[0]) > limits.argumentBytes || len(args[1]) > limits.argumentBytes-len(args[0]) {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	f, err := bounded.unframeBatch(true, args[0], 19)
	if err != nil || string(f[0]) != "DRWA/SUPPLY_ACTION/experimental1" ||
		len(f[1]) != 1 || supplyAccountingClass(f[1][0]) != supplyOrdinaryIncrease ||
		string(f[2]) != core.BuiltInFunctionESDTLocalMint {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	for _, i := range []int{6, 7, 8, 9, 10, 12, 13} {
		if len(f[i]) != 8 {
			return none, errSupplyAccounting
		}
	}
	number := func(i int) uint64 { return binary.BigEndian.Uint64(f[i]) }
	if number(6) != registrationGenesisEpoch || number(7) != 0 || number(8) != uint64(core.Fungible) ||
		number(9) != 0 || number(10) != 0 || number(13) < number(12) ||
		!vmcommon.ValidateToken(f[3]) || len(f[4]) != bounded.hasher.Size() || len(f[5]) != len(core.SystemAccountAddress) ||
		len(f[14]) != bounded.hasher.Size() || len(f[15]) != 0 || len(f[16]) != 0 || len(f[17]) != 0 ||
		len(f[11]) == 0 || len(f[11]) > limits.amountBytes || f[11][0] == 0 {
		return none, errSupplyAccounting
	}
	inner, err := bounded.unframeBatch(true, f[18], 2)
	if err != nil || !bytes.Equal(inner[0], f[3]) || len(inner[1]) > limits.amountBytes ||
		new(big.Int).SetBytes(inner[1]).Cmp(new(big.Int).SetBytes(f[11])) != 0 {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	b := supplyActionBody{class: supplyOrdinaryIncrease, function: core.BuiltInFunctionESDTLocalMint,
		token: bytes.Clone(f[3]), cebHash: bytes.Clone(f[4]), origin: bytes.Clone(f[5]), epoch: number(6),
		family: uint32(core.Fungible), quantity: new(big.Int).SetBytes(f[11]), validFrom: HeaderMilliseconds(number(12)),
		validUntil: HeaderMilliseconds(number(13)), evidence: bytes.Clone(f[14])}
	pair, err := bounded.unframeBatch(true, args[1], 2)
	if err != nil {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	pa, err := decodeFirstSupplyCertificate(bounded, pair[0], scopedPA, limits)
	if err != nil {
		return none, err
	}
	sa, err := decodeFirstSupplyCertificate(bounded, pair[1], scopedSA, limits)
	if err != nil {
		return none, err
	}
	// The inner input here is only a detached representation of native
	// arguments; the authenticated original owner supplies actual VM context.
	return nativeInitialSupply{body: b, inner: &vmcommon.ContractCallInput{Function: b.function,
		VMInput: vmcommon.VMInput{Arguments: inner}}, pa: pa, sa: sa}, nil
}

func decodeFirstSupplyCertificate(codec *registrationRecords, raw []byte, purpose string,
	limits initialSupplyPhysicalLimits) (supplyActionCertificate, error) {
	var none supplyActionCertificate
	if len(raw) > limits.certificateBytes {
		return none, errSupplyAccounting
	}
	fields, err := codec.unframeBatch(true, raw, 3)
	if err != nil {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	body, err := decodeCertificateBody(codec, fields[0])
	if err != nil || string(body.purpose) != purpose ||
		string(body.operation) != "DRWA/SUPPLY_CERTIFICATE/experimental1" || body.version != 1 {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	count, err := registrationFrameFieldCount(fields[1], limits.members, 8)
	if err != nil || count == 0 {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	indices, err := codec.unframeBatch(true, fields[1], count)
	if err != nil {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	signatures, err := codec.unframeBatch(true, fields[2], count)
	if err != nil {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	out := supplyActionCertificate{raw: bytes.Clone(fields[0]), indices: make([]uint64, count), signatures: signatures}
	for i, index := range indices {
		if len(index) != 8 || len(signatures[i]) == 0 {
			return none, errSupplyAccounting
		}
		out.indices[i] = binary.BigEndian.Uint64(index)
		if i > 0 && out.indices[i-1] >= out.indices[i] {
			return none, errSupplyAccounting
		}
	}
	return out, nil
}

func samePhysicalSupplyCertificate(a, b supplyActionCertificate) bool {
	return bytes.Equal(a.raw, b.raw) && slices.Equal(a.indices, b.indices) && slices.EqualFunc(a.signatures, b.signatures, bytes.Equal)
}

// matchFirstSupplyPhysical compares the competent owner's returned plan
// against the exact two original arguments using the ONE P05 encoder. Only
// the existing independent policy and certificate verifiers can admit it.
func matchFirstSupplyPhysical(codec *registrationRecords, raw []byte, decoded, plan nativeInitialSupply,
	limits initialSupplyPhysicalLimits) error {
	bounded, err := boundedInitialSupplyCodec(codec, limits)
	if err != nil || plan.inner == nil || decoded.inner == nil ||
		!slices.EqualFunc(decoded.inner.Arguments, plan.inner.Arguments, bytes.Equal) ||
		!samePhysicalSupplyCertificate(decoded.pa, plan.pa) || !samePhysicalSupplyCertificate(decoded.sa, plan.sa) {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	canonical, err := encodeExactSupplyBody(bounded, plan.body, plan.inner, limits.amountBytes)
	if err != nil || !bytes.Equal(canonical, raw) {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	return nil
}
