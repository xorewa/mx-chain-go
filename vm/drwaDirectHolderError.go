package vm

import "errors"

// ErrDRWADirectHolderRefused is the deterministic refusal of the installed
// native value owner. Native storage and execution faults do not use it.
var ErrDRWADirectHolderRefused = errors.New("DRWA native operation refused")
