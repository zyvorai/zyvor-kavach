// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// The containment request ledger: who asked, who approved or rejected it, and when. It is a record only. Nothing in
// this ledger isolates, blocks or changes a host, whatever it says; an approval is a note for the people who run the
// network. Orders that do act on a host are a different thing with their own opt-in (response_server.go).

const containMax = 2000

// ContainmentDecision is one entry of a request's history.
type ContainmentDecision struct {
	Time     time.Time `json:"time"`
	Actor    string    `json:"actor"`
	Decision string    `json:"decision"` // recorded | approved | rejected | withdrawn
	Note     string    `json:"note,omitempty"`
}

var containPath string // guarded by containMu

func loadContainment(path string) {
	containMu.Lock()
	defer containMu.Unlock()
	containPath, containment = path, nil
	if path == "" {
		return
	}
	b, err := stateReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err == nil {
		err = json.Unmarshal(b, &containment)
	}
	if err != nil {
		log.Printf("containment ledger %s is unreadable (%v); moved aside, starting empty", path, err)
		_ = stateRename(path, path+".corrupt-"+time.Now().UTC().Format("20060102T150405Z"))
		containment = nil
	}
}

func saveContainmentLocked() error {
	if containPath == "" {
		return nil
	}
	b, err := json.Marshal(containment)
	if err != nil {
		return err
	}
	return stateWriteFile(containPath, b)
}

// containActor names the caller from the credential. named is true when it identifies one person; a name the client
// sent is kept only for the shared token and sessions without a user, and then marked as claimed.
func containActor(r *http.Request, token, claimed string) (actor string, named bool) {
	if user, ok := sessionIdentity(r, token); ok && user != "" {
		return "user:" + user, true
	}
	if p, ok := requestUserToken(r); ok {
		return "user:" + p.User, true
	}
	if c := apClip(strings.TrimSpace(claimed), 80); c != "" && c != "console" {
		return "shared credential (claimed: " + c + ")", false
	}
	return "shared credential", false
}

// containRequested reports whether the latest live request for a host asks for containment. Rejected and withdrawn
// requests do not count; a lift request ends it only once approved.
func containRequested(list []ContainmentRequest, host string) bool {
	on := false
	for _, c := range list {
		if c.Host != host || c.Status == "rejected" || c.Status == "withdrawn" {
			continue
		}
		if c.Action == "contain_request" {
			on = true
		} else if c.Status == "approved" {
			on = false
		}
	}
	return on
}

var containDecisions = map[string]string{"approve": "approved", "reject": "rejected", "withdraw": "withdrawn"}

func decideContainment(token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdminOrSession(w, r, token); !ok {
			return
		}
		var body struct {
			Decision string `json:"decision"`
			Note     string `json:"note"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil || containDecisions[body.Decision] == "" {
			http.Error(w, "decision must be approve, reject or withdraw", http.StatusBadRequest)
			return
		}
		actor, named := containActor(r, token, "")
		containMu.Lock()
		defer containMu.Unlock()
		for i := range containment {
			c := &containment[i]
			if c.ID != r.PathValue("id") {
				continue
			}
			if c.Status != "recorded" {
				http.Error(w, "request is already "+c.Status, http.StatusConflict)
				return
			}
			if body.Decision == "approve" && named && c.Actor == actor {
				http.Error(w, "another person has to approve your own request", http.StatusForbidden)
				return
			}
			old := *c
			c.Status = containDecisions[body.Decision]
			c.History = append(append([]ContainmentDecision{}, c.History...), ContainmentDecision{Time: time.Now().UTC(), Actor: actor, Decision: c.Status, Note: apClip(body.Note, 500)})
			if err := saveContainmentLocked(); err != nil {
				*c = old
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
			AppendAudit(token, "containment."+c.Status, c.Host+" "+c.ID+" by "+actor)
			writeJSON(w, c)
			return
		}
		http.Error(w, "no such request", http.StatusNotFound)
	}
}

func newContainID(now time.Time, n int) string {
	return "cnt-" + now.Format("20060102150405.000") + "-" + strconv.Itoa(n)
}
