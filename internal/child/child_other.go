//go:build !linux && !windows

package child

// Run starts nothing off Linux and Windows.
func Run(Spec) Result { return Result{Termination: SpawnFailed} }
