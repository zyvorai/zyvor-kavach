// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"fmt"
	"net/url"
	"os"
)

const guestkitUsage = `usage:
  kavachctl guestkit ingest FILE [--host NAME]   import GuestKit inspect or security-profile JSON (admin token)
  kavachctl guestkit assets                      offline VM assets and scores`

const guestkitMaxBytes = 4 << 20 // mirrors the server limit

func guestkitCmd(args []string) error {
	if len(args) == 1 && args[0] == "assets" {
		return request("GET", "/v1/guestkit/assets", nil)
	}
	if len(args) == 0 || args[0] != "ingest" {
		return fmt.Errorf("%s", guestkitUsage)
	}
	pos, f, _ := omParse(args[1:], "host")
	if len(pos) != 1 {
		return fmt.Errorf("%s", guestkitUsage)
	}
	data, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	if len(data) > guestkitMaxBytes {
		return fmt.Errorf("%s is %d bytes, over the %d byte limit", pos[0], len(data), guestkitMaxBytes)
	}
	path := "/v1/guestkit/report"
	if f["host"] != "" {
		path += "?" + url.Values{"host": {f["host"]}}.Encode()
	}
	return request("POST", path, data)
}
