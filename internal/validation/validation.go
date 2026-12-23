package validation

import "regexp"

var (
	loginPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	namePattern  = regexp.MustCompile(`^[\p{L}\p{N}_-][\p{L}\p{N}_. -]*$`)
)

func ValidLogin(login string) bool { return loginPattern.MatchString(login) }

func ValidName(name string) bool {
	return len(name) <= 200 && namePattern.MatchString(name)
}

var ValidID = regexp.MustCompile("^[0-9a-f]{32}$").MatchString
