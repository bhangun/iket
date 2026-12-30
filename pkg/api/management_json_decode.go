package api

import (
	"encoding/json"
	"errors"
	"io"
)

// decodeSingleJSON accepts exactly one JSON value and rejects trailing values
// or non-whitespace data. This keeps request parsing unambiguous at security
// sensitive certificate and enrollment boundaries.
func decodeSingleJSON(r io.Reader, destination any) error {
	decoder := json.NewDecoder(r)
	if err := decoder.Decode(destination); err != nil {
		return err
	}

	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("request body must contain exactly one JSON value")
		}
		return err
	}
	return nil
}
