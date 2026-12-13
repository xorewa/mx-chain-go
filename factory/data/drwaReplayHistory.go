package data

func (dcf *dataComponentsFactory) drwaReplayHashSize() int {
	if !dcf.retainDRWAReplayHistory {
		return 0
	}
	return dcf.core.Hasher().Size()
}
