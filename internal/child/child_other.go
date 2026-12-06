//go:build !linux

package child

// Run starts nothing off Linux: the process boundary of run_with_secret on Windows is a later stage.
func Run(Spec) Result { return Result{Termination: SpawnFailed} }
