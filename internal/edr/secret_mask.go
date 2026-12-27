// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// Masking of stored records. The patterns are in internal/secretmask; see docs/secret-masking.md.

import "github.com/zyvorai/zyvor-kavach/internal/secretmask"

const maskJWT = secretmask.JWT

// MaskSecrets replaces the tokens and passwords recognised in s.
func MaskSecrets(s string) string { return secretmask.Mask(s) }

// ---- records ----

// maskEvent masks an event's command line. An event without an id is given the one it had before masking, so that
// the same event sent again, or read back from an older ledger, is still recognised.
func maskEvent(e Event) Event {
	if c := MaskSecrets(e.Command); c != e.Command {
		e.ID = eventID(e)
		e.Command = c
	}
	return e
}

func maskFinding(f Finding) Finding {
	f.Description = MaskSecrets(f.Description)
	f.Destination = MaskSecrets(f.Destination)
	f.Evidence = maskEvent(f.Evidence)
	return f
}

// maskFindings masks in place a slice this process owns, such as one just read from storage.
func maskFindings(fs []Finding) []Finding {
	for i := range fs {
		fs[i] = maskFinding(fs[i])
	}
	return fs
}

func maskTelemetry(e TelemetryEvent) TelemetryEvent {
	e.Command = MaskSecrets(e.Command)
	e.ValueData = MaskSecrets(e.ValueData)
	e.Target = MaskSecrets(e.Target)
	e.Path = MaskSecrets(e.Path)
	e.Cwd = MaskSecrets(e.Cwd)
	return e
}

func maskTelemetrySlice(in []TelemetryEvent) []TelemetryEvent {
	out := make([]TelemetryEvent, len(in))
	for i, e := range in {
		out[i] = maskTelemetry(e)
	}
	return out
}

// maskValues masks every string in a decoded JSON value, in place where it is a map or a slice.
func maskValues(v any) any {
	switch x := v.(type) {
	case string:
		return MaskSecrets(x)
	case map[string]any:
		for k, vv := range x {
			x[k] = maskValues(vv)
		}
	case []any:
		for i := range x {
			x[i] = maskValues(x[i])
		}
	}
	return v
}
