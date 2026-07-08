package models

import "testing"

func TestOutputFormatConstants(t *testing.T) {
	// Catch accidental renames or whitespace drift in the public string values.
	cases := map[OutputFormat]string{
		OutputFormatText: "text",
		OutputFormatJSON: "json",
		OutputFormatCSV:  "csv",
	}
	for got, want := range cases {
		if string(got) != want {
			t.Errorf("OutputFormat constant = %q, want %q", string(got), want)
		}
	}
}

func TestConfigZeroValue(t *testing.T) {
	// Construct a zero Config and confirm the OutputFormat is text-equivalent
	// when default-initialized — caller code can rely on this.
	c := Config{}
	if c.OutputFormat != "" {
		t.Errorf("zero Config.OutputFormat = %q, want empty", c.OutputFormat)
	}
	if c.Verbose {
		t.Errorf("zero Config.Verbose = true, want false")
	}
}
