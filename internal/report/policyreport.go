package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/vmsilvamolina/federa/internal/fed"
	"github.com/vmsilvamolina/federa/internal/version"
)

// WGPolicyV1Alpha2 is the PolicyReport API consumed by Kyverno and Policy Reporter.
const WGPolicyV1Alpha2 = "wgpolicyk8s.io/v1alpha2"

type prMeta struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
}

type prSummary struct {
	Pass  int `json:"pass"`
	Fail  int `json:"fail"`
	Warn  int `json:"warn"`
	Error int `json:"error"`
	Skip  int `json:"skip"`
}

type prTimestamp struct {
	Seconds int64 `json:"seconds"`
	Nanos   int32 `json:"nanos"`
}

type prResource struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
}

type prResult struct {
	Source     string            `json:"source"`
	Policy     string            `json:"policy"`
	Rule       string            `json:"rule"`
	Category   string            `json:"category"`
	Severity   string            `json:"severity"`
	Result     string            `json:"result"`
	Scored     bool              `json:"scored"`
	Message    string            `json:"message"`
	Timestamp  prTimestamp       `json:"timestamp"`
	Resources  []prResource      `json:"resources,omitempty"`
	Properties map[string]string `json:"properties"`
}

type policyReport struct {
	APIVersion string     `json:"apiVersion"`
	Kind       string     `json:"kind"`
	Metadata   prMeta     `json:"metadata"`
	Summary    prSummary  `json:"summary"`
	Results    []prResult `json:"results"`
}

// PolicyReportOptions controls the ClusterPolicyReport output.
type PolicyReportOptions struct {
	Name string // default "federa"
	Now  time.Time
}

// PolicyReport writes findings as a ClusterPolicyReport (JSON, kubectl-applyable).
// Findings are cross-cloud, so the report is cluster-scoped; findings about a
// Kubernetes object (FED005) reference it in resources.
func PolicyReport(w io.Writer, findings []fed.Finding, opts PolicyReportOptions) error {
	if opts.Name == "" {
		opts.Name = "federa"
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	ts := prTimestamp{Seconds: opts.Now.Unix(), Nanos: int32(opts.Now.Nanosecond())}

	rep := policyReport{
		APIVersion: WGPolicyV1Alpha2,
		Kind:       "ClusterPolicyReport",
		Metadata: prMeta{Name: opts.Name, Labels: map[string]string{
			"app.kubernetes.io/managed-by": "federa",
		}},
		Results: []prResult{},
	}

	for _, f := range findings {
		rule, _ := fed.RuleByID(f.ID)
		r := prResult{
			Source: "federa", Policy: f.ID, Rule: rule.Name,
			Category: "Workload Identity Federation", Severity: string(f.Severity),
			Result: "fail", Scored: true, Message: prMessage(f), Timestamp: ts,
			Properties: map[string]string{
				"cloud": string(f.Cloud), "principal": f.Principal, "issuer": f.Issuer,
				"fingerprint": Fingerprint(f), "version": version.Version,
				// Policy Reporter keys results by resource, policy, rule
				// and message unless resultID is set. Cloud findings have
				// no Kubernetes resource and some share a message (two
				// principals with the same blast radius), so without it
				// one of them is silently dropped.
				"resultID": Fingerprint(f),
			},
		}
		if f.Resource != nil {
			r.Resources = []prResource{{APIVersion: "v1", Kind: f.Resource.Kind, Namespace: f.Resource.Namespace, Name: f.Resource.Name}}
			if f.Resource.Cluster != "" {
				r.Properties["cluster"] = f.Resource.Cluster
			}
		}
		rep.Results = append(rep.Results, r)
		rep.Summary.Fail++
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// prMessage prefixes cloud findings with their principal: report viewers show
// the message, not the properties, and a finding with no Kubernetes resource
// would otherwise not say which principal it is about.
func prMessage(f fed.Finding) string {
	if f.Resource != nil || f.Principal == "" {
		return f.Message
	}
	return string(f.Cloud) + ":" + f.Principal + ": " + f.Message
}
