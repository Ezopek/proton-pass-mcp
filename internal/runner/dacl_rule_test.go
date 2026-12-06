package runner

import "testing"

const (
	me     = "S-1-5-21-1-2-3-1001"
	other  = "S-1-5-21-1-2-3-1002"
	users  = "S-1-5-32-545"
	every  = "S-1-1-0"
	rights = fileReadData | fileWriteData | fileAppendData
)

func allow(sid string, mask uint32, flags uint8) aclEntry {
	return aclEntry{Type: aceAllowed, Flags: flags, Mask: mask, SID: sid}
}

func private(entries ...aclEntry) aclDescription {
	return aclDescription{Owner: me, HasDACL: true, Entries: append([]aclEntry{
		allow(me, genericAll, 0), allow(sidSystem, genericAll, 0), allow(sidAdministrators, genericAll, 0),
	}, entries...)}
}

func TestTheRuleForTheSessionDirectory(t *testing.T) {
	for name, c := range map[string]struct {
		d    aclDescription
		want bool
	}{
		"only the user and the system principals":         {private(), true},
		"TrustedInstaller may hold any right":             {private(allow(sidTrustedInstall, genericAll, 0)), true},
		"another user may read the data":                  {private(allow(other, fileReadData, 0)), false},
		"the Users group may write":                       {private(allow(users, fileWriteData, 0)), false},
		"Everyone may append":                             {private(allow(every, fileAppendData, 0)), false},
		"a generic read right counts":                     {private(allow(users, genericRead, 0)), false},
		"a right to delete a child counts":                {private(allow(users, fileDeleteChild, 0)), false},
		"a right to delete counts, inherited too":         {private(allow(users, rightDelete, aceInheritOnly)), false},
		"a right to change the DACL counts":               {private(allow(users, rightWriteDAC, 0)), false},
		"an inherit-only entry reaches the session files": {private(allow(users, rights, aceInheritOnly)), false},
		"CREATOR OWNER is the user":                       {private(allow(sidCreatorOwner, genericAll, aceInheritOnly)), true},
		"a deny entry does not count":                     {private(aclEntry{Type: 1, Mask: rights, SID: users}), true},
		"a right that is not data does not count":         {private(allow(users, 0x80, 0)), true},
		"an object entry cannot be read, so it fails":     {private(aclEntry{Type: 5, Mask: 0, SID: users}), false},
		"no DACL":               {aclDescription{Owner: me}, false},
		"another owner":         {aclDescription{Owner: other, HasDACL: true}, false},
		"Administrators own it": {aclDescription{Owner: sidAdministrators, HasDACL: true}, true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := checkACL(roleSessionDirectory, me, c.d); got != c.want {
				t.Fatalf("got %v", got)
			}
		})
	}
}

func TestTheRuleForTheBackendFile(t *testing.T) {
	for name, c := range map[string]struct {
		mask uint32
		want bool
	}{
		"read and execute":  {fileReadData | 0x20, true},
		"write data":        {fileWriteData, false},
		"append data":       {fileAppendData, false},
		"delete":            {rightDelete, false},
		"write DACL":        {rightWriteDAC, false},
		"write owner":       {rightWriteOwner, false},
		"generic write":     {genericWrite, false},
		"generic all":       {genericAll, false},
		"generic read only": {genericRead, true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := checkACL(roleBackendFile, me, private(allow(users, c.mask, 0))); got != c.want {
				t.Fatalf("got %v", got)
			}
		})
	}
}

func TestTheRuleForAnAncestorAllowsCreatingButNotReplacing(t *testing.T) {
	for name, c := range map[string]struct {
		mask uint32
		want bool
	}{
		"read and list":         {fileReadData | 0x20, true},
		"create files":          {fileWriteData, true},
		"create subdirectories": {fileAppendData, true},
		"delete a child":        {fileDeleteChild, false},
		"delete the directory":  {rightDelete, false},
		"write DACL":            {rightWriteDAC, false},
		"write owner":           {rightWriteOwner, false},
		"generic write":         {genericWrite, false},
		"generic all":           {genericAll, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := checkACL(roleAncestor, me, private(allow(users, c.mask, 0))); got != c.want {
				t.Fatalf("got %v", got)
			}
		})
	}
}

func TestAnInheritOnlyEntryDoesNotCountForTheFileOrAnAncestor(t *testing.T) {
	d := private(allow(users, genericAll, aceInheritOnly)) // as C:\ has for Authenticated Users
	if !checkACL(roleAncestor, me, d) || !checkACL(roleBackendFile, me, d) {
		t.Fatal("refused")
	}
}
