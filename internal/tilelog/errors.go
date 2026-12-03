package tilelog

import (
	"errors"
	"fmt"
	"strings"
)

type categoryError struct {
	category string
	err      error
}

func (e categoryError) Error() string { return e.err.Error() }
func (e categoryError) Unwrap() error { return e.err }

// Errorf returns an error like fmt.Errorf, but with a category derived from
// the format suitable for a metrics label.
func Errorf(format string, args ...interface{}) error {
	category, _, _ := strings.Cut(format, "%")
	category = strings.TrimSpace(category)
	category = strings.TrimSuffix(category, ":")
	err := fmt.Errorf(format, args...)
	if subCatErr := new(categoryError); errors.As(err, subCatErr) {
		category = category + ": " + subCatErr.category
	}
	return categoryError{category: category, err: err}
}

// WithCategory returns err with the given category.
func WithCategory(category string, err error) error {
	return categoryError{category: category, err: err}
}

// ErrorCategory returns the category of an error made by [Errorf] or
// [WithCategory].
func ErrorCategory(err error) string {
	var categoryErr categoryError
	if errors.As(err, &categoryErr) {
		return categoryErr.category
	}
	return "?"
}
