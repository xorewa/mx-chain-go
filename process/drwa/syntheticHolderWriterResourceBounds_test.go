package drwa

// syntheticC01WriterResourceBounds is the scoped structural geometry from
// R38 a26236afe8 and owner entry 257. The type does not supply selected
// values, profile evidence, appointment, gas, or permission to write.
type syntheticC01WriterResourceBounds struct {
	limits                                                                              scopedAuthorityLimits
	canonicalPreimageBytes, wrappedProofBytes, decisionBytes, pendingFinalEnvelopeBytes int
}

// syntheticC01WriterResourceProjection retains the five lengths in the
// measured P2/C01 structural domain. A native consumer must independently
// derive them from the original codecs before using this check.
type syntheticC01WriterResourceProjection struct {
	requestBytes, canonicalPreimageBytes, wrappedProofBytes, decisionBytes, pendingFinalEnvelopeBytes int
}

// validateC01WriterResourceProjection is the read-only dimensional part of
// R38's preflightSelectedC01WriterResourceProjection. A valid projection
// means only that its supplied sizes fit; it does not establish the applied
// profile, eligibility, authority, a resource owner, or native execution.
func validateC01WriterResourceProjection(bounds syntheticC01WriterResourceBounds, projection syntheticC01WriterResourceProjection) error {
	if projection.requestBytes <= 0 || uint64(projection.requestBytes) > bounds.limits.bytes {
		return ErrHolderDecisionAdmission
	}
	for _, dimension := range [][2]int{
		{projection.canonicalPreimageBytes, bounds.canonicalPreimageBytes},
		{projection.wrappedProofBytes, bounds.wrappedProofBytes},
		{projection.decisionBytes, bounds.decisionBytes},
		{projection.pendingFinalEnvelopeBytes, bounds.pendingFinalEnvelopeBytes},
	} {
		if dimension[0] <= 0 || dimension[0] > dimension[1] {
			return ErrHolderDecisionAdmission
		}
	}
	return nil
}
