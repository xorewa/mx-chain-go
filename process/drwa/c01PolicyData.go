package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
)

const (
	c01TransferMode    = "gated-direct"
	c01ValuePolicyTag  = "DRWA/CEB/C01_VALUE_POLICY/candidate1"
	c01HolderPolicyTag = "DRWA/CEB/C01_HOLDER_POLICY/candidate1"
)

// Owner216 selects only these exact first-synthetic C01 policy projections.
// These discriminators name logical policy rows, not native ingress classes,
// a canonical reconciliation subject, an appointment or a verified effect.
type c01ValueSelection struct {
	phase, family, operation, locus, scope string
}

type c01D4Applicability struct {
	operation, subject string
}

// c01PolicyData is the detached interpretation of three exact CEB fields.
// Its rows select possible new-value operations and mandatory applicability,
// not permission to execute. No independent resource, D4, authority, case,
// current-CEB or deployment evidence is supplied by this representation.
type c01PolicyData struct {
	transferMode                                                                            string
	newValue                                                                                [2]c01ValueSelection
	d4                                                                                      [4]c01D4Applicability
	sourceMustRemainEligible                                                                bool
	maxBeneficialUnits, percentageNumerator, percentageDenominator, resaleDelayMilliseconds uint64
	originAttribution                                                                       string
}

type c01PolicyFields struct {
	transferMode, capabilityMatrix, eligibilityPolicy []byte
}

// selectedC01PolicyData is the one exact bounded interpretation selected by
// Owner216. These are logical policy constants, not actual quantities, price,
// native subject keys, or evidence of the origin's beneficial attribution.
func selectedC01PolicyData() c01PolicyData {
	return c01PolicyData{
		transferMode: c01TransferMode,
		newValue: [2]c01ValueSelection{
			{"OPEN", core.FungibleESDT, "DIRECT_TRANSFER", "SAME_ORIGIN_SHARD", "FIRST_EVIDENCED_UNSOLD_DISTRIBUTION"},
			{"SETUP", core.FungibleESDT, "INITIAL_SUPPLY_INCREASE", "ORIGIN_ONLY", "ORIGIN_ONLY_INITIAL_ISSUANCE"},
		},
		d4: [4]c01D4Applicability{
			{"P1", "FIRST_DISTRIBUTION_SOURCE_RECIPIENT_EFFECT"},
			{"P3_PRE", "UNSOLD_ORIGIN_INVENTORY"},
			{"P3", "INITIAL_SUPPLY_EFFECT_CONTINUING_SUPPLY_STATE"},
			{"TERMINAL", "APPLICABLE_TERMINAL_INVENTORY_OR_CLAIM"},
		},
		sourceMustRemainEligible: false,
		maxBeneficialUnits:       100,
		percentageNumerator:      20,
		percentageDenominator:    100,
		resaleDelayMilliseconds:  60000,
		originAttribution:        "EVIDENCED_UNSOLD_ORIGIN_ONLY",
	}
}

// encodeC01PolicyFields encodes the selected fixed grammar with the existing
// exact native Batch primitive. It produces only fields 6, 7 and 11, not a
// CEB or any evidence/current pointer. It never accepts caller policy values.
func encodeC01PolicyFields(codec *registrationRecords) (c01PolicyFields, error) {
	var none c01PolicyFields
	if codec == nil || check.IfNil(codec.marshaller) {
		return none, errCEBBody
	}
	data := selectedC01PolicyData()
	fixedFrame := func(fields ...[]byte) ([]byte, error) { return codec.frameBatch(true, fields...) }
	values := make([][]byte, len(data.newValue))
	for i, row := range data.newValue {
		var err error
		values[i], err = fixedFrame([]byte(row.phase), []byte(row.family), []byte(row.operation), []byte(row.locus), []byte(row.scope))
		if err != nil {
			return none, err
		}
	}
	valueRows, err := fixedFrame(values...)
	if err != nil {
		return none, err
	}
	mandatory := make([][]byte, len(data.d4))
	for i, row := range data.d4 {
		mandatory[i], err = fixedFrame([]byte(row.operation), []byte(row.subject))
		if err != nil {
			return none, err
		}
	}
	d4Rows, err := fixedFrame(mandatory...)
	if err != nil {
		return none, err
	}
	matrix, err := fixedFrame([]byte(c01ValuePolicyTag), valueRows, d4Rows)
	if err != nil {
		return none, err
	}
	// Owner216 selects false exactly. The numeric values encode logical
	// policy constants, not a new native amount width or amount operand.
	holder, err := fixedFrame([]byte(c01HolderPolicyTag), []byte{0},
		binary.BigEndian.AppendUint64(nil, data.maxBeneficialUnits),
		binary.BigEndian.AppendUint64(nil, data.percentageNumerator),
		binary.BigEndian.AppendUint64(nil, data.percentageDenominator),
		binary.BigEndian.AppendUint64(nil, data.resaleDelayMilliseconds),
		[]byte(data.originAttribution))
	if err != nil {
		return none, err
	}
	return c01PolicyFields{transferMode: []byte(data.transferMode), capabilityMatrix: matrix, eligibilityPolicy: holder}, nil
}

// decodeC01PolicyData matches all three exact canonical sections of the
// selected grammar. Since this interpretation is fixed (including order,
// lengths and values), equality to the native canonical encoding is the
// decoder; no general parser, alternate encoding or implicit default exists.
// The caller must have independently selected this exact synthetic profile
// and verified the complete current CEB and its native dependencies. This
// helper neither asserts that selection nor interprets any other CEB field.
func decodeC01PolicyData(codec *registrationRecords, body *cebBody) (*c01PolicyData, error) {
	if body == nil || body.tokenType != uint32(core.Fungible) ||
		!bytes.Equal(body.closurePlan, []byte("preserve-and-close")) {
		return nil, errCEBBody
	}
	expected, err := encodeC01PolicyFields(codec)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(body.transferMode, expected.transferMode) ||
		!bytes.Equal(body.capabilityMatrix, expected.capabilityMatrix) ||
		!bytes.Equal(body.eligibilityPolicy, expected.eligibilityPolicy) {
		return nil, errCEBBody
	}
	data := selectedC01PolicyData()
	return &data, nil
}
