package systemSmartContracts

import (
	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
)

// M8BootstrapLabelInput supplies a candidate ordinary public label
// vocabulary and an explicit logical selection. It supplies no token state.
type M8BootstrapLabelInput struct {
	Labels     []esdtmetadata.NativeLabelEntry
	SelectedID string
}

// M8BootstrapPublicLabelsInput distinguishes native definition TokenName and
// TickerName from nonce MetaData.Name. The effective name maximum, if known,
// is supplied explicitly by the competent ordinary configuration owner.
type M8BootstrapPublicLabelsInput struct {
	TokenName, TickerName       M8BootstrapLabelInput
	EffectiveMaxTokenNameLength *uint32
}

type M8BootstrapLabelMaterial struct {
	Compiled, SelectionFound bool
	NativeGrammarMatches     bool
	EnumIDs                  []string
	SelectedID               string
	SelectedValue            []byte
	MaximumValueBytes        uint64
	MaximumNativeFieldBytes  uint64
}

// M8BootstrapPublicLabelsMaterial is detached ordinary evidence. The grammar
// excludes the effective maximum where no value is supplied. It is not
// token creation, an approved programme vocabulary or a declaration of native
// registration/admission success.
type M8BootstrapPublicLabelsMaterial struct {
	TokenName, TickerName       M8BootstrapLabelMaterial
	EffectiveMaxTokenNameLength *uint32 `json:",omitempty"`
	NameEffectiveMaximumMatches *bool   `json:",omitempty"`
}

// MeasureM8BootstrapPublicLabels reuses the native ordinary name/ticker
// grammar and generated definition DTO to measure a supplied candidate.
// No caller, token state, identifier generation or native operation is used.
func MeasureM8BootstrapPublicLabels(input M8BootstrapPublicLabelsInput) M8BootstrapPublicLabelsMaterial {
	base := (&ESDTDataV2{}).Size()
	out := M8BootstrapPublicLabelsMaterial{
		TokenName: measureBootstrapLabel(input.TokenName, func(value []byte) bool {
			return len(value) >= minLengthForTokenName && isTokenNameHumanReadable(value)
		}, func(value []byte) int {
			return (&ESDTDataV2{TokenName: value}).Size() - base
		}),
		TickerName: measureBootstrapLabel(input.TickerName, isTickerValid, func(value []byte) int {
			return (&ESDTDataV2{TickerName: value}).Size() - base
		}),
	}
	if input.EffectiveMaxTokenNameLength != nil {
		maximum := *input.EffectiveMaxTokenNameLength
		matches := out.TokenName.Compiled && out.TokenName.MaximumValueBytes <= uint64(maximum)
		out.EffectiveMaxTokenNameLength, out.NameEffectiveMaximumMatches = &maximum, &matches
	}
	return out
}

func measureBootstrapLabel(input M8BootstrapLabelInput, grammar func([]byte) bool, size func([]byte) int) M8BootstrapLabelMaterial {
	out := M8BootstrapLabelMaterial{SelectedID: input.SelectedID}
	vocabulary, ok := esdtmetadata.CompileNativeLabelVocabulary(input.Labels)
	if !ok {
		return out
	}
	out.Compiled, out.NativeGrammarMatches = true, true
	out.EnumIDs = vocabulary.IDs()
	out.SelectedValue, out.SelectionFound = vocabulary.Encode(input.SelectedID)
	out.MaximumValueBytes = vocabulary.MaximumValueBytes()
	for _, id := range out.EnumIDs {
		value, _ := vocabulary.Encode(id) // ids are from this exact compiled vocabulary
		out.NativeGrammarMatches = out.NativeGrammarMatches && grammar(value)
		out.MaximumNativeFieldBytes = max(out.MaximumNativeFieldBytes, uint64(size(value)))
	}
	return out
}
