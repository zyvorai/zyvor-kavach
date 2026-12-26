// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"fmt"
	"regexp"
	"strings"
)

const controllerHostName = "kavach-controller"

// formerAgentPod matches a pod of the agent DaemonSet (kavach-agent-<5 characters of the Kubernetes name alphabet>).
// Agents older than the NODE_NAME change recorded their rows under it.
var formerAgentPod = regexp.MustCompile(`^kavach-agent-[bcdfghjklmnpqrstvwxz2456789]{5}$`)

// controllerHost is the name the controller's own inventory is recorded under. In a cluster the hostname is
// the pod name, which changes on every rollout and would leave one stale "host" behind each time.
func controllerHost(hostname string, inCluster bool) string {
	if inCluster || hostname == "" {
		return controllerHostName
	}
	return hostname
}

// dropFormerPods removes rows recorded under a pod name of this Deployment
// (<name>-<replicaset hash>-<5 characters>). The collectors label the controller's own rows "agent", so the
// source does not tell them apart; agent pods are named differently. Uploaded SBOMs are kept.
func (d *DomainInventory) dropFormerPods(podName string) {
	parts := strings.Split(podName, "-")
	if len(parts) < 3 {
		return
	}
	former := regexp.MustCompile("^" + regexp.QuoteMeta(strings.Join(parts[:len(parts)-2], "-")) + "-[a-z0-9]{6,10}-[a-z0-9]{5}$")
	d.dropHosts(former)
}

// dropFormerAgentPods removes inventory rows recorded under an agent pod name. Uploaded SBOMs are kept. Findings and
// events are records of what was observed and are left alone.
func (d *DomainInventory) dropFormerAgentPods() {
	d.dropHosts(formerAgentPod)
}

func (d *DomainInventory) dropHosts(former *regexp.Regexp) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for domain, rows := range d.rows {
		kept := rows[:0]
		for _, r := range rows {
			source := fmt.Sprint(r["source"])
			if source != "sbom-upload" && former.MatchString(fmt.Sprint(r["host"])) {
				continue
			}
			kept = append(kept, r)
		}
		d.rows[domain] = kept
	}
}
