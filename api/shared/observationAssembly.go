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
// The caller is responsible for source admission and for the ownership of the
// supplied DTO values and references. A nil time remains absent on the wire.
func AssembleObservationReportV1(availability ObservationAvailability, subject *PublicObservationSubject, observations []PublicObservation, reportedAt *time.Time) (ObservationReportV1, error) {
	timestamp, err := observationAssemblyTimestamp(reportedAt)
	if err != nil {
		return ObservationReportV1{}, err
	}
	report := ObservationReportV1{
		SchemaVersion: ObservationVersionV1,
		Availability:  availability,
		Subject:       subject,
		Observations:  observations,
		ReportedAtMs:  timestamp,
	}
	if !validObservationReport(report) {
		return ObservationReportV1{}, ErrMalformedObservation
	}
	return report, nil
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
