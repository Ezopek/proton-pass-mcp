//go:build !linux && !darwin && !windows

package child

// Run starts nothing off Linux, macOS and Windows.
func Run(Spec) Result { return Result{Termination: SpawnFailed} }
