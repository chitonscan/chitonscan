package spool

// MapErrForTest is mapErr, for the tests of the package that only see its exports.
func MapErrForTest(err error) error { return mapErr(err) }
