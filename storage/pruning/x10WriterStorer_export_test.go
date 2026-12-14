package pruning

// ClearNativePersisters sets up the existing no-active-persister removal case.
func (w *DRWAWriterStorer) ClearNativePersisters() {
	w.native.ClearPersisters()
}

// NativePersistersEpochs reads the native test fixture's retained epochs.
func (w *DRWAWriterStorer) NativePersistersEpochs() []uint32 {
	return w.native.GetPersistersEpochs()
}
