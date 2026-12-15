package drwa

import "bytes"

// repairCEBRepresentationObservation reports the remaining represented fields
// alongside the business observation. Equality of representation is neither
// necessary nor sufficient for compatible interpretation across releases.
type repairCEBRepresentationObservation struct {
	business                                       repairCEBBusinessObservation
	epoch, metadataSchema, gasProfile, commitments bool
	manifest                                       repairReferenceObservation
	references                                     repairReferenceObservation
}

// observeRepairCEBRepresentation reports decoded fields and occurrence counts
// using the existing CEB reference producer. It does not authenticate the
// bodies, evaluate their opaque contents or provide a readiness decision.
func observeRepairCEBRepresentation(a, b *cebBody) (repairCEBRepresentationObservation, error) {
	business, err := observeRepairCEBBusiness(a, b)
	if err != nil {
		return repairCEBRepresentationObservation{}, err
	}
	return repairCEBRepresentationObservation{
		business:       business,
		epoch:          a.epoch == b.epoch,
		metadataSchema: bytes.Equal(a.metadataSchemaIDs, b.metadataSchemaIDs),
		gasProfile:     bytes.Equal(a.gasProfile, b.gasProfile),
		commitments:    bytes.Equal(a.commitments, b.commitments),
		manifest:       observeRepairReferenceOccurrences([]LocalDependencyReference{a.manifest}, []LocalDependencyReference{b.manifest}),
		references:     observeRepairReferenceOccurrences(a.references(), b.references()),
	}, nil
}
