package main

import (
	"strings"
	"testing"
)

func TestResolvePassword(t *testing.T) {
	cases := []struct {
		name      string
		flag      string
		stdinFlag bool
		stdinIn   string
		env       string
		want      string
	}{
		{name: "flag wins over env", flag: "fromflag", env: "fromenv", want: "fromflag"},
		{name: "flag wins over stdin", flag: "fromflag", stdinFlag: true, stdinIn: "fromstdin", want: "fromflag"},
		{name: "stdin wins over env", stdinFlag: true, stdinIn: "fromstdin\n", env: "fromenv", want: "fromstdin"},
		{name: "env used when flag and stdin empty", env: "fromenv", want: "fromenv"},
		{name: "stdin strips trailing CRLF", stdinFlag: true, stdinIn: "secret\r\n", want: "secret"},
		{name: "stdin preserves internal whitespace", stdinFlag: true, stdinIn: "hello world\n", want: "hello world"},
		{name: "nothing provided returns empty", want: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolvePassword(tc.flag, tc.stdinFlag, tc.env, strings.NewReader(tc.stdinIn))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("resolvePassword(%q, %v, %q, %q) = %q, want %q",
					tc.flag, tc.stdinFlag, tc.env, tc.stdinIn, got, tc.want)
			}
		})
	}
}
