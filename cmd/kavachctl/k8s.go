// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"fmt"
	"os"
)

const k8sUsage = `usage: kavachctl k8s summary|flows|assets
       kavachctl k8s hubble -file flows.json        (output of: hubble observe -o json)
       kavachctl k8s inventory -file inventory.json (output of: kubectl get nodes,pods,vm,vmi,events -A -o json)`

func k8sCmd(args []string) error {
	if len(args) == 1 {
		switch args[0] {
		case "summary", "flows", "assets":
			return request("GET", "/v1/k8s/"+args[0], nil)
		}
	}
	if len(args) == 3 && (args[0] == "hubble" || args[0] == "inventory") && args[1] == "-file" {
		b, err := os.ReadFile(args[2])
		if err != nil {
			return err
		}
		return request("POST", "/v1/k8s/"+args[0], b)
	}
	return fmt.Errorf("%s", k8sUsage)
}
