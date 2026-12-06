package runner

// The Windows access rule, written over plain values so that it is tested on every system. The
// Windows files read an object's security descriptor into these values and ask the rule.

// Access rights (winnt.h) that the rule looks at.
const (
	fileReadData    uint32 = 0x00000001 // list a directory
	fileWriteData   uint32 = 0x00000002 // create a file in a directory
	fileAppendData  uint32 = 0x00000004 // create a subdirectory
	fileDeleteChild uint32 = 0x00000040
	rightDelete     uint32 = 0x00010000
	rightWriteDAC   uint32 = 0x00040000
	rightWriteOwner uint32 = 0x00080000
	genericAll      uint32 = 0x10000000
	genericWrite    uint32 = 0x40000000
	genericRead     uint32 = 0x80000000
)

// ACE types and flags (winnt.h).
const (
	aceAllowed         = 0x00
	aceAllowedCallback = 0x09
	aceInheritOnly     = 0x08
)

// Well-known SIDs that may hold any right.
const (
	sidCreatorOwner    = "S-1-3-0" // becomes the owner of what is created, so the user
	sidSystem          = "S-1-5-18"
	sidAdministrators  = "S-1-5-32-544"
	sidTrustedInstall  = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	rightsUntrustedDir = fileReadData | fileWriteData | fileAppendData | fileDeleteChild | rightDelete | rightWriteDAC | rightWriteOwner | genericRead | genericWrite | genericAll
	rightsUntrustedBin = fileWriteData | fileAppendData | rightDelete | rightWriteDAC | rightWriteOwner | genericWrite | genericAll
	// Creating new entries (FILE_WRITE_DATA, FILE_APPEND_DATA on a directory) is allowed in an ancestor:
	// it is the Windows counterpart of a sticky directory, and C:\ could not pass without it.
	rightsUntrustedAncestor = fileDeleteChild | rightDelete | rightWriteDAC | rightWriteOwner | genericWrite | genericAll
)

// aclEntry is one access control entry of a discretionary ACL.
type aclEntry struct {
	Type  uint8
	Flags uint8
	Mask  uint32
	SID   string
}

// aclRole says what an object is for, and so which rights an untrusted principal may not hold.
type aclRole int

const (
	roleSessionDirectory aclRole = iota
	roleBackendFile
	roleAncestor
)

// aclDescription is what the rule reads of an object: its owner, whether it has a DACL at all, and the entries.
type aclDescription struct {
	Owner   string
	HasDACL bool
	Entries []aclEntry
}

func (r aclRole) untrusted() uint32 {
	switch r {
	case roleSessionDirectory:
		return rightsUntrustedDir
	case roleBackendFile:
		return rightsUntrustedBin
	}
	return rightsUntrustedAncestor
}

// checkACL is the rule: the owner is the current user or a system principal; a missing DACL is
// refused; an ALLOW entry for any other principal may not carry a right the role forbids. Inherited
// entries count (they are part of the effective DACL), INHERIT_ONLY entries count for the session
// directory (they reach its files) and are skipped for the others, DENY entries are skipped,
// and a type of ALLOW entry the rule cannot read is refused.
func checkACL(role aclRole, user string, d aclDescription) bool {
	trusted := func(sid string) bool {
		return sid == user || sid == sidCreatorOwner || sid == sidSystem || sid == sidAdministrators || sid == sidTrustedInstall
	}
	if !trusted(d.Owner) || !d.HasDACL {
		return false
	}
	for _, e := range d.Entries {
		switch e.Type {
		case aceAllowed, aceAllowedCallback:
		case 0x05, 0x0b, 0x0d, 0x0f: // object and compound ALLOW entries: another layout, never produced for files
			return false
		default: // DENY, audit and label entries grant nothing
			continue
		}
		// An inherit-only entry grants nothing on the directory itself, but it becomes a grant on what is
		// created in it: for the session directory that is the session files, so it counts there.
		if (e.Flags&aceInheritOnly != 0 && role != roleSessionDirectory) || trusted(e.SID) {
			continue
		}
		if e.Mask&role.untrusted() != 0 {
			return false
		}
	}
	return true
}
