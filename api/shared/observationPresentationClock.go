package shared

import (
	"errors"
	"time"
)

// ErrObservationAssemblyClock is a presentation-component error, not an
// observation or operation outcome. Supplier errors are not included in it.
var ErrObservationAssemblyClock = errors.New("observation presentation clock unavailable")

// ObservationAssemblyClock supplies the actual presentation assembly instant.
// A successful nil value explicitly indicates that the instant is absent.
// An error indicates a failed call, rather than an absent optional value.
// Selection of a real supplier belongs to the eventual presentation caller.
type ObservationAssemblyClock func() (*time.Time, error)

// AssembleObservationPresentationV1 obtains one explicitly supplied assembly
// instant per invocation, assembles a report and returns its ordinary API
// envelope. The clock is required as a dependency; there is no default clock.
// This experimental component is not registered as an endpoint, establishes no
// observation source or freshness and never uses a producer or block timestamp.
func AssembleObservationPresentationV1(clock ObservationAssemblyClock, availability ObservationAvailability, subject *PublicObservationSubject, observations []PublicObservation) (GenericAPIResponse, error) {
	if clock == nil {
		return GenericAPIResponse{}, ErrObservationAssemblyClock
	}
	instant, err := clock()
	if err != nil {
		return GenericAPIResponse{}, ErrObservationAssemblyClock
	}
	wire, err := assembleObservationReportV1Wire(availability, subject, observations, instant)
	if err != nil {
		return GenericAPIResponse{}, err
	}
	return observationPresentationEnvelopeFromWire(wire), nil
}
