package shared

import (
	"math"
	"strconv"
	"time"
)

// AssembleObservationReportV1 combines explicitly supplied public presentation
// data. The caller supplies availability, subject, observations and (optionally)
// presentation assembly time; this function does not discover any of them,
// establish their provenance or create an observation. In particular, it does
// not consult a clock, a block timestamp, a native source or an API route.
// The caller is responsible for source admission and must keep the supplied
// DTO values stable during the call. The returned report owns a detached
// snapshot of those values. A nil time remains absent on the wire.
func AssembleObservationReportV1(availability ObservationAvailability, subject *PublicObservationSubject, observations []PublicObservation, reportedAt *time.Time) (ObservationReportV1, error) {
	wire, err := assembleObservationReportV1Wire(availability, subject, observations, reportedAt)
	if err != nil {
		return ObservationReportV1{}, err
	}
	return DecodeObservationReport(wire)
}

// The wire is also the snapshot used by presentation callers that do not need
// to retain a typed report.
func assembleObservationReportV1Wire(availability ObservationAvailability, subject *PublicObservationSubject, observations []PublicObservation, reportedAt *time.Time) ([]byte, error) {
	timestamp, err := observationAssemblyTimestamp(reportedAt)
	if err != nil {
		return nil, err
	}
	report := ObservationReportV1{
		SchemaVersion: ObservationVersionV1,
		Availability:  availability,
		Subject:       subject,
		Observations:  observations,
		ReportedAtMs:  timestamp,
	}
	return EncodeObservationReport(report)
}

// observationAssemblyTimestamp handles the entire unsigned Unix-ms wire range,
// including epoch zero. Sub-millisecond precision is truncated, and an absent
// instant is not replaced with a local clock reading or a zero timestamp.
func observationAssemblyTimestamp(at *time.Time) (*ObservationUnixMs, error) {
	if at == nil {
		return nil, nil
	}
	// Check the time range before converting to avoid signed UnixMilli overflow.
	upperExclusive := time.Unix(int64(math.MaxUint64/1000), int64(math.MaxUint64%1000+1)*int64(time.Millisecond))
	if at.Before(time.Unix(0, 0)) || !at.Before(upperExclusive) {
		return nil, ErrMalformedObservation
	}
	millis := uint64(at.Unix())*1000 + uint64(at.Nanosecond()/int(time.Millisecond))
	value := ObservationUnixMs(strconv.FormatUint(millis, 10))
	return &value, nil
}
