package drwa

// X65 ADMIT.txt admits only storage-derived synthetic Q03 engineering
// component bounds. These values are test-scoped qualification budgets, not
// a production gas schedule, complete carrier tariff or root-start reserve.
const (
	x43R2AckStorageBudget    uint64 = 15_369_150
	x43R2WriterStorageBudget uint64 = 36_943_000
)

type x43R2StorageComponent uint8

const (
	x43R2AckWork x43R2StorageComponent = iota + 1
	x43R2WriterWork
)

// x43R2WithinStorageBudget gates the actual measured native work of each
// Q03 component. An unrecognized component cannot borrow either allowance.
func x43R2WithinStorageBudget(component x43R2StorageComponent, measured uint64) error {
	var budget uint64
	switch component {
	case x43R2AckWork:
		budget = x43R2AckStorageBudget
	case x43R2WriterWork:
		budget = x43R2WriterStorageBudget
	default:
		return ErrRootEffectivity
	}
	if measured > budget {
		return ErrRootEffectivity
	}
	return nil
}
