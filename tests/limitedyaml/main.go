// Command limitedyaml unmarshals a YAML document with gopkg.in/yaml.v2 v2.2.4.
// That module's decode.go is the same file Kubernetes v1.16.2 vendors, which
// rejects documents whose alias expansion exceeds the ratio added for the
// API-server parser limits.
package main

import (
	"fmt"
	"io"
	"os"

	yaml "gopkg.in/yaml.v2"
)

func main() {
	body, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var out interface{}
	if err := yaml.Unmarshal(body, &out); err != nil {
		fmt.Println("rejected")
		return
	}
	fmt.Println("accepted")
}
