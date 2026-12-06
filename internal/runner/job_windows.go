//go:build windows

package runner

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// job is a Job Object that kills every process in it when it is terminated or closed. It is created
// without JOB_OBJECT_LIMIT_BREAKAWAY_OK, so a process in it cannot leave it.
type job struct{ h windows.Handle }

func newJob() (*job, error) {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &job{h: h}, nil
}

// assign puts the process with this id into the job.
func (j *job) assign(pid int) error {
	p, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid)) // #nosec G115 -- a process id is a positive 32-bit number
	if err != nil {
		return err
	}
	defer windows.CloseHandle(p)
	return windows.AssignProcessToJobObject(j.h, p)
}

// kill terminates every process of the job and closes it; the job is not usable afterwards.
func (j *job) kill() {
	_ = windows.TerminateJobObject(j.h, 1)
	_ = windows.CloseHandle(j.h)
}
