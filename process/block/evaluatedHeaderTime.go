package block

import "github.com/multiversx/mx-chain-core-go/data"

// Bind the native proposal owner's existing installation position and lifetime.
// Upstream hooks/stubs without the optional adapter retain their exact installer;
// they cannot furnish a DRWA HeaderTimeSource merely by using this fallback.
func beginEvaluatedHeaderTime(hook interface {
	SetCurrentHeader(data.HeaderHandler) error
}, candidate ...data.HeaderHandler) (
	func(data.HeaderHandler) error, func(), error) {
	// Candidate-less metachain proposals have not passed the native type
	// checks. Preserve their upstream validation and notification path;
	// there is no header-time operation to acquire for such an input.
	if len(candidate) == 0 {
		return hook.SetCurrentHeader, func() {}, nil
	}
	if len(candidate) == 1 {
		if owner, exists := hook.(interface {
			BeginDRWAHeaderEvaluationForHeader(data.HeaderHandler) (func(data.HeaderHandler) error, func(), error)
		}); exists {
			return owner.BeginDRWAHeaderEvaluationForHeader(candidate[0])
		}
	}
	if owner, exists := hook.(interface {
		BeginDRWAHeaderEvaluation() (func(data.HeaderHandler) error, func(), error)
	}); exists {
		return owner.BeginDRWAHeaderEvaluation()
	}
	return hook.SetCurrentHeader, func() {}, nil
}
