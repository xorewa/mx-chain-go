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

// installLegacyEvaluatedHeader gives a legacy (pre-Supernova) block evaluation
// the same native header-time owner as the proposal paths: the candidate is
// installed through the owner's installer and the evaluation stays live until
// the returned end runs. For a block DRWA does not enforce, the owner marks the
// evaluation "before enforcement", so a DRWA operation reached by transaction
// content is denied (owner decision 77 rule A) instead of failing the block as
// an execution fault - which halted the R8 metachain. A hook without the owner
// keeps the exact native installation and nothing to end.
func installLegacyEvaluatedHeader(hook interface {
	SetCurrentHeader(data.HeaderHandler) error
}, header data.HeaderHandler) (func(), error) {
	install, end, err := beginEvaluatedHeaderTime(hook, header)
	if err != nil {
		return func() {}, err
	}
	if err = install(header); err != nil {
		end()
		return func() {}, err
	}
	return end, nil
}
