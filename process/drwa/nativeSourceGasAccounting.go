package drwa

// nativeSourceSpendFitsRemainder compares gas at the same point in the native
// lifecycle. CarrierReservation.Remaining is the budget left outside Source
// and the retained leg; the built-in consumes from that budget. A VM output's
// GasRemaining is instead the gas left after the built-in. Subtract it from
// the validated native input provision and require the exact native charge.
// This route has no source refund for an under-spent built-in, so a surplus
// cannot be silently passed into retained work either.
func nativeSourceSpendFitsRemainder(provided, outputRemaining, reservationRemaining uint64) bool {
	return outputRemaining <= provided && provided-outputRemaining == reservationRemaining
}
