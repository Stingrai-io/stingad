package output

import (
	"testing"

	"github.com/stingrai-io/stingad/pkg/models"
)

func TestSetVerbose(t *testing.T) {
	defer SetVerbose(false) // restore global state

	SetVerbose(true)
	if !verbose {
		t.Error("SetVerbose(true) did not toggle the package variable")
	}

	SetVerbose(false)
	if verbose {
		t.Error("SetVerbose(false) did not toggle the package variable")
	}
}

func TestSetOutputFormat(t *testing.T) {
	defer SetOutputFormat(models.OutputFormatText) // restore default

	for _, f := range []models.OutputFormat{
		models.OutputFormatText,
		models.OutputFormatJSON,
		models.OutputFormatCSV,
	} {
		SetOutputFormat(f)
		if outputFormat != f {
			t.Errorf("SetOutputFormat(%q) did not set package variable", f)
		}
	}
}
