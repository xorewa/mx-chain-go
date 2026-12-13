package common

import "sync"

// StartupWork fences and joins work belonging to one component creation attempt.
// A nil tracker admits work without tracking it.
type StartupWork struct {
	mut    sync.Mutex
	fenced bool
	active sync.WaitGroup
}

// Enter admits a callback before it touches any component owned by the attempt.
func (work *StartupWork) Enter() bool {
	if work == nil {
		return true
	}
	work.mut.Lock()
	defer work.mut.Unlock()
	if work.fenced {
		return false
	}
	work.active.Add(1)
	return true
}

// Done releases an admitted operation after its last component access.
func (work *StartupWork) Done() {
	if work != nil {
		work.active.Done()
	}
}

// Go admits detached work before dispatch, so a drain includes queued work.
func (work *StartupWork) Go(run func()) bool {
	if work == nil {
		go run()
		return true
	}
	if !work.Enter() {
		return false
	}
	go func() {
		defer work.Done()
		run()
	}()
	return true
}

// Fence prevents new work. Owners must signal any blocked work before joining.
func (work *StartupWork) Fence() {
	work.mut.Lock()
	work.fenced = true
	work.mut.Unlock()
}

// Wait joins all admitted work. The caller must fence first.
func (work *StartupWork) Wait() {
	work.active.Wait()
}
