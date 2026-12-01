package vm

import logger "github.com/multiversx/mx-chain-logger-go"

var drwaRefusalLog = logger.GetOrCreate("vm/drwa/refusal")

// DRWA's public error boundary preserves the internal error chain but exposes
// only the reviewed route text. The detailed error belongs in the node log,
// never in a transaction result or VM callback.
type drwaPublicError struct {
	text  string
	cause error
}

func (e *drwaPublicError) Error() string { return e.text }
func (e *drwaPublicError) Unwrap() error { return e.cause }

// NewDRWAPublicError is used only on DRWA-owned refusal paths with a non-nil
// cause and a fixed, reviewed route string. It does not change error identity
// for errors.Is/As or the caller's outcome.
func NewDRWAPublicError(text string, cause error) error {
	drwaRefusalLog.Debug(text, "error", cause.Error())
	return &drwaPublicError{text: text, cause: cause}
}

// DRWAOriginalError recovers the original error at an internal-only boundary.
// In particular the legacy DB-error classifier compares the original Error()
// string, not errors.Is. Never use this result in a caller-visible message.
func DRWAOriginalError(err error) error {
	for {
		public, ok := err.(*drwaPublicError)
		if !ok {
			return err
		}
		err = public.cause
	}
}
