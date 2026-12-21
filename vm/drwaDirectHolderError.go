package vm

import "errors"

// ErrDRWADirectHolderRefused is the deterministic refusal of the installed
// native value owner. Native storage and execution faults do not use it.
var ErrDRWADirectHolderRefused = errors.New("DRWA native operation refused")

// ErrDRWAValueCarrierPending leaves an incoming regulated value result in
// its cross-shard miniblock, unapplied, while no destination value owner can
// consume it. It is not a DRWA execution fault: the destination keeps
// creating and processing blocks, as with a pending emergency carrier.
var ErrDRWAValueCarrierPending = errors.New("DRWA value carrier awaits its destination owner")
