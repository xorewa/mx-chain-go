package shared

import (
	"encoding/json"
	"unicode/utf8"
)

// ObservationPresentationEnvelope renders an already supplied v1 display report
// under the ordinary API envelope. The envelope's success describes encoding
// only. It does not supply or change the report's availability, sources, or
// outcomes, and it does not register an endpoint.
//
// A caller must handle a returned error; no response is constructed for an
// unsupported schema or invalid presentation.
func ObservationPresentationEnvelope(report ObservationReportV1) (GenericAPIResponse, error) {
	wire, err := EncodeObservationReport(report)
	if err != nil {
		return GenericAPIResponse{}, err
	}

	return observationPresentationEnvelopeFromWire(wire), nil
}

func observationPresentationEnvelopeFromWire(wire []byte) GenericAPIResponse {
	return GenericAPIResponse{
		Data: json.RawMessage(wire),
		Code: ReturnCodeSuccess,
	}
}

// DecodeObservationPresentationEnvelope reads the wire output of
// ObservationPresentationEnvelope. Transport success permits decoding the
// versioned data member; it does not establish an observation outcome.
// Ordinary API responses remain separate: their status and error cannot
// supply a v1 report, and error text is never propagated to the display.
// This is an experimental codec entry point, not an installed consumer.
func DecodeObservationPresentationEnvelope(wire []byte) (ObservationReportV1, error) {
	object, err := observationObject(wire)
	if err != nil || !utf8.Valid(wire) {
		return observationLimitation(ObservationMalformed), ErrMalformedObservation
	}

	var code *ReturnCode
	var message *string
	if json.Unmarshal(object["code"], &code) != nil || code == nil || *code != ReturnCodeSuccess ||
		json.Unmarshal(object["error"], &message) != nil || message == nil || *message != "" {
		return observationLimitation(ObservationMalformed), ErrMalformedObservation
	}

	return DecodeObservationReport(object["data"])
}
