//go:build !darwin

package ajkcore

func setRealtimeClass(uintptr) {} // iOS / macOS only
