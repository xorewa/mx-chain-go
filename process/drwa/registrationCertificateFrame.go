package drwa

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// RegistrationCertificateFrame reads the three certificates of a registration
// call from its third argument (owner decision 59, option A:
// "DRWARegisterToken(intent_id, type_specific_body, certificate_frame)").
//
// EXPERIMENTAL format, not a released one ("The certificate frame remains
// experimental until the production formats are approved"): the frame is the
// native Batch encoding of exactly three non-empty fields, in this order — the
// REGISTER_TOKEN_ADMISSION certificate of the current admission authority, the
// PROGRAM_ADMINISTRATION possession certificate of the intent's proposed
// Program Administration set, the independent REGISTER_TOKEN approval. The
// frame is transport only: it is in no certificate's signed bytes, it carries
// no authority, and an exchanged order fails at the certificates' own
// verification. Missing, empty, extra or non-canonical content is refused.
type RegistrationCertificateFrame struct {
	codec *registrationRecords
}

// NewRegistrationCertificateFrame creates the reader; frameBytes bounds the
// whole frame.
func NewRegistrationCertificateFrame(marshaller marshal.Marshalizer, hasher hashing.Hasher, frameBytes int) (*RegistrationCertificateFrame, error) {
	if check.IfNil(marshaller) || check.IfNil(hasher) || frameBytes <= 0 {
		return nil, ErrRegistrationIngress
	}
	return &RegistrationCertificateFrame{codec: &registrationRecords{marshaller: marshaller, hasher: hasher, maxBytes: frameBytes}}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (f *RegistrationCertificateFrame) IsInterfaceNil() bool { return f == nil }

// RegistrationCertificates is RegistrationCertificateSource.
func (f *RegistrationCertificateFrame) RegistrationCertificates(input *vmcommon.ContractCallInput) ([]byte, []byte, []byte, error) {
	if f == nil || input == nil || len(input.Arguments) != 3 {
		return nil, nil, nil, ErrRegistrationIngress
	}
	fields, err := registrationBoundedFields(f.codec, input.Arguments[2], 3, 3, f.codec.maxBytes)
	if err != nil {
		return nil, nil, nil, ErrRegistrationIngress
	}
	for _, field := range fields {
		if len(field) == 0 {
			return nil, nil, nil, ErrRegistrationIngress
		}
	}
	return fields[0], fields[1], fields[2], nil
}
