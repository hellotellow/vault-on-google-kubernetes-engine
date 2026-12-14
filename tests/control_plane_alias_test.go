package tests

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	yaml "gopkg.in/yaml.v2"
)

// aliasBomb is a compact YAML alias document. Kubernetes 1.11.2 feeds request
// bodies to gopkg.in/yaml.v2 at 670d4cfe (see Godeps), whose alias() walk has
// no expansion cap, so this document becomes 9^6 leaf scalars. yaml.v2 v2.2.4,
// whose decode.go matches the Kubernetes v1.16.2 vendor tree, rejects it.
func aliasBomb() string {
	return "" +
		"a: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\n" +
		"b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\n" +
		"c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\n" +
		"d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\n" +
		"e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]\n" +
		"f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]\n" +
		"g: *f\n"
}

func TestAliasBombIsRejectedByPatchedDecoder(t *testing.T) {
	if got := limitedDecoderVerdict(t, aliasBomb()); got != "rejected" {
		t.Fatalf("patched decoder verdict = %q, want rejected", got)
	}
}

func TestDocumentedControlPlaneRejectsAnonymousAliasBomb(t *testing.T) {
	readme := readRepoFile(t, "README.md")
	if err := anonymousAliasBombExposure(t, readme); err != nil {
		t.Fatal(err)
	}
}

func TestPatchedOrUnreachableClusterCreatePasses(t *testing.T) {
	patched := "gcloud container clusters create vault \\\n  --cluster-version 1.13.12-gke.1 \\\n"
	if err := anonymousAliasBombExposure(t, patched); err != nil {
		t.Fatal(err)
	}
	unauthenticatedRemoved := "gcloud container clusters create vault \\\n  --cluster-version 1.16.2-gke.1 \\\n"
	if err := anonymousAliasBombExposure(t, unauthenticatedRemoved); err != nil {
		t.Fatal(err)
	}
	closed := "gcloud container clusters create vault \\\n  --cluster-version 1.11.2-gke.9 \\\n  --enable-private-endpoint \\\n"
	if err := anonymousAliasBombExposure(t, closed); err != nil {
		t.Fatal(err)
	}
}

func anonymousAliasBombExposure(t *testing.T, source string) error {
	t.Helper()
	spec, ok := parseClusterCreate(source)
	if !ok {
		return errString("cluster create command is missing or has no --cluster-version")
	}
	bomb := aliasBomb()
	if !anonymousInternetCanReachBodyDecoder(spec) {
		// No anonymous client outside the operator network can deliver a body
		// to the create handler, so the decoder is not in this attack.
		return nil
	}
	if spec.version.decoderRejectsExcessiveAliases() {
		if got := limitedDecoderVerdict(t, bomb); got != "rejected" {
			return errString("version " + spec.version.raw + " is classified as patched, but the patched decoder returned " + got)
		}
		return nil
	}

	var expanded interface{}
	if err := yaml.Unmarshal([]byte(bomb), &expanded); err != nil {
		return errString("unpatched decoder returned " + err.Error() + " for " + spec.version.raw)
	}
	leaves := countLeaves(expanded)
	return errString("cluster create pins " + spec.version.raw + " with a public API and anonymous create on selfsubjectaccessreviews/selfsubjectrulesreviews; yaml.v2 " + vulnerableYAMLRevision + " expanded a " + strconv.Itoa(len(bomb)) + "-byte document to " + strconv.Itoa(leaves) + " leaves")
}

type errString string

func (e errString) Error() string { return string(e) }

const vulnerableYAMLRevision = "670d4cfef0544295bc27a114dbac37980d83185a"

type clusterSpec struct {
	version                         gkeVersion
	masterAuthorizedNetworks        bool
	masterAuthorizedNetworksSet     bool
	authorizedCIDRs                 []string
	privateEndpoint                 bool
	privateNodes                    bool
	anonymousAuthenticationExplicit string
}

type gkeVersion struct {
	raw                      string
	major, minor, patch, gke int
	hasGKE                   bool
}

func (v gkeVersion) cmp(major, minor, patch int) int {
	if v.major != major {
		return v.major - major
	}
	if v.minor != minor {
		return v.minor - minor
	}
	return v.patch - patch
}

// decoderRejectsExcessiveAliases reports whether this GKE build contains the
// alias-ratio check. Upstream lines are the ones that shipped the check.
// GKE release notes for 16 October 2019 also name earlier patch builds that
// include the same fix.
func (v gkeVersion) decoderRejectsExcessiveAliases() bool {
	if v.hasGKE {
		switch {
		case v.major == 1 && v.minor == 12 && v.patch == 10 && v.gke >= 15:
			return true
		case v.major == 1 && v.minor == 13 && v.patch == 11 && v.gke >= 5:
			return true
		case v.major == 1 && v.minor == 14 && v.patch == 7 && v.gke >= 10:
			return true
		case v.major == 1 && v.minor == 15 && v.patch == 4 && v.gke >= 15:
			return true
		}
	}
	switch {
	case v.major > 1:
		return true
	case v.minor > 16:
		return true
	case v.minor == 16:
		return v.patch >= 2
	case v.minor == 15:
		return v.patch >= 5
	case v.minor == 14:
		return v.patch >= 8
	case v.minor == 13:
		return v.patch >= 12
	default:
		return false
	}
}

// anonymousCreateAuthorized is true when the default bootstrap binding lets
// system:unauthenticated create SelfSubjectAccessReview and
// SelfSubjectRulesReview. That binding is present in v1.13.12 and removed in
// v1.14.0.
func (v gkeVersion) anonymousCreateAuthorized() bool {
	return v.cmp(1, 14, 0) < 0
}

func anonymousInternetCanReachBodyDecoder(spec clusterSpec) bool {
	if spec.privateEndpoint {
		return false
	}
	switch strings.ToUpper(spec.anonymousAuthenticationExplicit) {
	case "LIMITED", "DISABLED", "FALSE":
		return false
	}
	if spec.masterAuthorizedNetworksSet && spec.masterAuthorizedNetworks && !cidrsOpenToInternet(spec.authorizedCIDRs) && spec.privateNodes {
		return false
	}
	return spec.version.anonymousCreateAuthorized()
}

func cidrsOpenToInternet(cidrs []string) bool {
	if len(cidrs) == 0 {
		return false
	}
	for _, cidr := range cidrs {
		switch strings.TrimSpace(cidr) {
		case "0.0.0.0/0", "::/0":
			return true
		}
	}
	return false
}

func parseClusterCreate(readme string) (clusterSpec, bool) {
	var spec clusterSpec
	scanner := bufio.NewScanner(strings.NewReader(readme))
	var block []string
	inCreate := false
	for scanner.Scan() {
		line := scanner.Text()
		if !inCreate {
			if strings.Contains(line, "gcloud container clusters create") {
				inCreate = true
				block = append(block, line)
				if !strings.HasSuffix(strings.TrimSpace(line), `\`) {
					break
				}
			}
			continue
		}
		block = append(block, line)
		if !strings.HasSuffix(strings.TrimSpace(line), `\`) {
			break
		}
	}
	if !inCreate {
		return spec, false
	}
	fields := strings.Fields(strings.ReplaceAll(strings.Join(block, " "), `\`, " "))
	for i := 0; i < len(fields); i++ {
		field := fields[i]
		name, value, hasValue := splitFlag(field)
		if !hasValue && i+1 < len(fields) && !strings.HasPrefix(fields[i+1], "-") {
			value = fields[i+1]
			hasValue = true
			i++
		}
		switch name {
		case "--cluster-version":
			spec.version = parseGKEVersion(value)
		case "--enable-master-authorized-networks":
			spec.masterAuthorizedNetworks = true
			spec.masterAuthorizedNetworksSet = true
		case "--no-enable-master-authorized-networks":
			spec.masterAuthorizedNetworks = false
			spec.masterAuthorizedNetworksSet = true
		case "--master-authorized-networks":
			spec.authorizedCIDRs = splitCSV(value)
		case "--enable-private-endpoint":
			spec.privateEndpoint = true
		case "--no-enable-private-endpoint":
			spec.privateEndpoint = false
		case "--enable-private-nodes":
			spec.privateNodes = true
		case "--no-enable-private-nodes":
			spec.privateNodes = false
		case "--anonymous-authentication-config":
			spec.anonymousAuthenticationExplicit = value
		}
	}
	return spec, spec.version.raw != ""
}

func splitFlag(field string) (name, value string, hasValue bool) {
	if !strings.HasPrefix(field, "--") {
		return "", "", false
	}
	if eq := strings.IndexByte(field, '='); eq >= 0 {
		return field[:eq], field[eq+1:], true
	}
	return field, "", false
}

func splitCSV(value string) []string {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parseGKEVersion(raw string) gkeVersion {
	v := gkeVersion{raw: raw}
	base := raw
	if i := strings.Index(raw, "-gke."); i >= 0 {
		base = raw[:i]
		n, err := strconv.Atoi(raw[i+len("-gke."):])
		if err == nil {
			v.hasGKE = true
			v.gke = n
		}
	}
	nums := strings.Split(base, ".")
	if len(nums) >= 1 {
		v.major, _ = strconv.Atoi(nums[0])
	}
	if len(nums) >= 2 {
		v.minor, _ = strconv.Atoi(nums[1])
	}
	if len(nums) >= 3 {
		v.patch, _ = strconv.Atoi(nums[2])
	}
	return v
}

func countLeaves(v interface{}) int {
	switch t := v.(type) {
	case map[interface{}]interface{}:
		n := 0
		for _, child := range t {
			n += countLeaves(child)
		}
		return n
	case []interface{}:
		n := 0
		for _, child := range t {
			n += countLeaves(child)
		}
		return n
	default:
		return 1
	}
}

func limitedDecoderVerdict(t *testing.T, document string) string {
	t.Helper()
	cmd := exec.Command("go", "run", ".")
	cmd.Dir = filepath.Join(moduleDir(t), "limitedyaml")
	cmd.Stdin = strings.NewReader(document)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("limited decoder: %v\n%s", err, stderr.String())
	}
	return strings.TrimSpace(stdout.String())
}

func moduleDir(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return wd
}

func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(moduleDir(t), "..", name)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}
