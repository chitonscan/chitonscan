package inspect

import (
	"bufio"
	"errors"
	"io"
	"slices"
	"strings"
)

// isPassword reports that err is a container that the password in use does not open.
func isPassword(err error) bool {
	var fault *ContainerError
	return errors.As(err, &fault) && fault.Kind == ErrorPassword
}

// eachPassword calls try with each of the request's passwords in turn, the one in use being j.password, until a call is
// not refused for the password: the first that opens what try opens, or the last refusal when none does. With no
// password it is called once, with none. So a container costs at most MaxPasswords runs of the tool.
func (j *job) eachPassword(try func() error) error {
	passwords := j.passwords
	if len(passwords) == 0 {
		passwords = []string{""}
	}
	var err error
	for _, password := range passwords {
		j.password = password
		if err = try(); !isPassword(err) {
			return err
		}
	}
	return err
}

// group is the entries from to to of a listing, which one run of 7-Zip reads with one password.
type group struct {
	password string
	from, to int
	// names are the files to extract, as 7-Zip names them, when the run is not of the whole archive.
	names []string
	// opened is whether the password is the one an encrypted entry of the group needs; the others of the group are
	// plain, and are read with any.
	opened bool
	// unopened is the one entry that no password opens: the container is at fault there.
	unopened bool
}

// failedByTest are the lines of a test of entries that say an entry does not extract, with its name after them: its
// checksum fails, or the password is wrong, or what it decrypts to is not data. A wrong ZipCrypto password passes the
// check of the entry's header about one time in 256, and so fails here, or when 7-Zip inflates what it decrypts to.
var failedByTest = []string{
	"CRC Failed : ", "Wrong password : ", "Data Error : ", "Data Error in encrypted file. Wrong password? : ",
}

// readErrors reads what 7-Zip prints, and gives its lines of errors, at most keep of them.
func readErrors(r io.Reader, keep int) ([]string, error) {
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 64<<10), maxLine)
	lines.Split(lineFeeds)
	var said []string
	for lines.Scan() {
		if line := lines.Text(); strings.HasPrefix(line, "ERROR:") && len(said) < keep {
			said = append(said, line)
		}
	}
	return said, lines.Err()
}

// test has 7-Zip test the named entries with the password, and gives those that it does not open: an entry opens only
// when it extracts and its checksum verifies.
func (j *job) test(password string, names []string) (map[string]bool, error) {
	j.password = password
	p, err := j.startOn([]string{"t"}, names)
	if err != nil {
		return nil, err
	}
	defer p.close()
	said, err := readErrors(p, 2*len(names)+64)
	if err != nil {
		return nil, err
	}
	code, err := p.status(j.ctx)
	if err != nil {
		return nil, err
	}
	if code == 0 || code == exitWarning {
		return map[string]bool{}, nil
	}
	failed := map[string]bool{}
	for _, line := range append(said, strings.Split(p.stderr.String(), "\n")...) {
		switch rest := strings.TrimPrefix(line, "ERROR: "); {
		case strings.Contains(line, "Can't allocate required memory"):
			return nil, &ContainerError{ErrorMemory, "7-Zip: " + ErrorMemory}
		case strings.HasPrefix(line, "ERROR: Unsupported Method"):
			return nil, &ContainerError{ErrorUnsupported, "7-Zip: " + ErrorUnsupported}
		default:
			for _, prefix := range failedByTest {
				if name, ok := strings.CutPrefix(rest, prefix); ok {
					failed[name] = true
				}
			}
		}
	}
	if code == exitMemory {
		return nil, &ContainerError{ErrorMemory, "7-Zip ran out of memory"}
	}
	if len(failed) == 0 {
		// It does not say which entries: it could not open the archive with this password at all.
		for _, name := range names {
			failed[name] = true
		}
	}
	return failed, nil
}

// selectable is whether 7-Zip can be asked for the entry by the name the listing gives: no wildcard is read, and no
// control character or list file's mark is in it.
func selectable(name string) bool {
	return name != "" && name[0] != '@' && !strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f })
}

// plan divides the listing into the runs that read it. With one password, or none, or no encrypted entry, it is one run
// of the whole archive. With several, each encrypted entry is opened by the first that opens it, found by testing them
// in turn on the entries still unopened, and the entries are read in runs of those that share a password, in the
// archive's order. At most MaxPasswords runs: a stream cannot be put together from more.
func (j *job) plan(l Listing) ([]group, error) {
	whole := []group{{password: j.password, from: 0, to: len(l.Entries), opened: true}}
	if len(j.passwords) < 2 {
		return whole, nil
	}
	encrypted := func(e Entry) bool { return e.Encrypted && !e.Dir && e.Size != 0 }
	var pending []string
	seen := map[string]bool{}
	for _, e := range l.Entries {
		if e.Dir {
			continue
		}
		if seen[e.Name] || !selectable(e.Name) {
			if slices.ContainsFunc(l.Entries, encrypted) {
				return nil, &ContainerError{ErrorUnsupported,
					"entries opened by several passwords that share a name or have an unusual one"}
			}
		}
		seen[e.Name] = true
		if encrypted(e) {
			pending = append(pending, e.Name)
		}
	}
	if len(pending) == 0 {
		return whole, nil
	}
	opens := map[string]string{}
	for _, password := range j.passwords {
		if len(pending) == 0 {
			break
		}
		failed, err := j.test(password, pending)
		if err != nil {
			return nil, err
		}
		var rest []string
		for _, name := range pending {
			if failed[name] {
				rest = append(rest, name)
			} else {
				opens[name] = password
			}
		}
		pending = rest
	}
	var groups []group
	for i, e := range l.Entries {
		password, needs := j.password, false
		if encrypted(e) {
			var ok bool
			if password, ok = opens[e.Name]; !ok {
				groups = append(groups, group{from: i, to: i + 1, unopened: true})
				continue
			}
			needs = true
		}
		last := len(groups) - 1
		switch {
		case last >= 0 && !groups[last].unopened && !needs:
			groups[last].to = i + 1
		case last >= 0 && !groups[last].unopened && (!groups[last].opened || groups[last].password == password):
			groups[last].to, groups[last].password, groups[last].opened = i+1, password, true
		default:
			groups = append(groups, group{password: password, from: i, to: i + 1, opened: needs})
		}
	}
	if len(groups) > MaxPasswords {
		return nil, &ContainerError{ErrorUnsupported, "entries that need more than a few changes of password"}
	}
	if len(groups) > 1 {
		for g := range groups {
			for _, e := range l.Entries[groups[g].from:groups[g].to] {
				if !e.Dir && e.Size != 0 {
					groups[g].names = append(groups[g].names, e.Name)
				}
			}
		}
	}
	return groups, nil
}
