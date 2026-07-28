package reporter

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/pkg/types"
)

type JSONReporter struct {
	Log *logger.Logger
}

func (r *JSONReporter) Write(report *types.Report) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")

	if err := encoder.Encode(report); err != nil {
		return fmt.Errorf("encode JSON report: %w", err)
	}

	return nil
}

func (r *JSONReporter) WriteToFile(report *types.Report, path string) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal JSON: %w", err)
	}

	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("write JSON file: %w", err)
	}

	r.Log.Info("JSON report written to: %s", path)
	return nil
}
