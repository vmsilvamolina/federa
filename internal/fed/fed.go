// Package fed holds the cloud-agnostic types shared by every federation analyzer.
package fed

import (
	"strings"
	"unicode/utf8"
)

type Cloud string

const (
	AWS   Cloud = "aws"
	GCP   Cloud = "gcp"
	Azure Cloud = "azure"
)

type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
)

// Check IDs. Same semantics in every cloud.
const (
	// FED001: any identity from the issuer can assume the principal.
	FED001 = "FED001"
	// FED002: trust matches a broad set of subjects (wildcard, namespace, pool).
	FED002 = "FED002"
	// FED003: audience not restricted.
	FED003 = "FED003"
	// FED004: the same issuer is used by more than one cluster, so tokens
	// from one cluster are accepted wherever the other is trusted.
	FED004 = "FED004"
	// FED005: a service account annotation points to a principal whose
	// trust does not accept that service account (broken or stale).
	FED005 = "FED005"
	// FED006: a principal is reachable from too many service accounts or
	// from more than one namespace (blast radius).
	FED006 = "FED006"
	// FED007: trust accepts an audience that belongs to another cloud, so a
	// token minted for that cloud can be replayed here.
	FED007 = "FED007"
	// FED008: a trust names an issuer that matches no collected cluster
	// (deleted cluster or uncollected source; a dangling self-hosted issuer
	// URL can be taken over).
	FED008 = "FED008"
	// FED009: a SPIRE registration entry gives a SPIFFE ID to every service
	// account of a namespace, and that ID can become cloud principals.
	FED009 = "FED009"
	// FED010: a federated principal holds admin or privilege-escalation
	// permissions, so whoever can become it controls its scope.
	FED010 = "FED010"
)

// K8s and SPIFFE are used as the Cloud of findings about clusters, service
// accounts and SPIRE entries.
const (
	K8s    Cloud = "k8s"
	SPIFFE Cloud = "spiffe"
)

type Finding struct {
	ID        string   `json:"id"`
	Severity  Severity `json:"severity"`
	Cloud     Cloud    `json:"cloud"`
	Principal string   `json:"principal"`
	Issuer    string   `json:"issuer,omitempty"`
	Message   string   `json:"message"`
	// Resource is set when the finding is about a Kubernetes object.
	Resource *Resource `json:"resource,omitempty"`
}

// Token describes the claims of a federated identity token under test.
type Token struct {
	Issuer string // optional; empty = any issuer
	Sub    string
	Aud    string // optional; empty = cloud default
}

type Verdict string

const (
	Allowed     Verdict = "ALLOWED"
	Denied      Verdict = "DENIED"
	Conditional Verdict = "CONDITIONAL" // depends on a condition federa cannot evaluate
)

// Access is the result of testing a Token against one trust grant.
type Access struct {
	Cloud     Cloud   `json:"cloud"`
	Principal string  `json:"principal"`
	Via       string  `json:"via"` // issuer, pool or credential name
	Verdict   Verdict `json:"verdict"`
	Note      string  `json:"note,omitempty"`
}

// DefaultAudience is the audience each cloud expects by default.
var DefaultAudience = map[Cloud]string{
	AWS:   "sts.amazonaws.com",
	Azure: "api://AzureADTokenExchange",
}

// AudienceOwner returns the cloud an audience value belongs to, if recognizable.
func AudienceOwner(aud string) (Cloud, bool) {
	switch {
	case aud == "sts.amazonaws.com":
		return AWS, true
	case strings.EqualFold(aud, "api://AzureADTokenExchange"):
		return Azure, true
	case strings.HasPrefix(aud, "//iam.googleapis.com/"),
		strings.HasPrefix(aud, "https://iam.googleapis.com/"):
		return GCP, true
	}
	return "", false
}

// ForeignAudience reports whether aud belongs to a cloud other than c.
func ForeignAudience(c Cloud, aud string) (Cloud, bool) {
	owner, ok := AudienceOwner(aud)
	if !ok || owner == c {
		return "", false
	}
	return owner, true
}

// NormalizeIssuer strips scheme and trailing slash so AWS-style issuers
// ("oidc.eks...") compare equal to URL-style ones ("https://oidc.eks.../").
func NormalizeIssuer(s string) string {
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	return strings.TrimSuffix(s, "/")
}

// IssuerMatches is true when want is empty or both issuers normalize equal.
func IssuerMatches(want, have string) bool {
	return want == "" || NormalizeIssuer(want) == NormalizeIssuer(have)
}

// Glob implements wildcard matching where '*' matches any sequence
// (including '/') and '?' one character, as IAM StringLike and Entra
// claimsMatchingExpression do.
// Every other character, '[', ']' and '\' included, is literal. Runs once
// per trust and token, so it allocates nothing.
func Glob(pattern, s string) bool {
	pi, vi := 0, 0
	star, mark := -1, 0 // last '*' in pattern, and the position in s it resumes from
	for vi < len(s) {
		_, w := utf8.DecodeRuneInString(s[vi:])
		switch {
		case pi < len(pattern) && pattern[pi] == '*':
			star, mark = pi, vi
			pi++
		case pi < len(pattern) && pattern[pi] == '?':
			pi++
			vi += w
		case pi < len(pattern) && pattern[pi] == s[vi]:
			pi++
			vi++
		case star >= 0:
			_, mw := utf8.DecodeRuneInString(s[mark:])
			mark += mw
			pi, vi = star+1, mark
		default:
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

// HasWildcard reports whether a pattern contains glob metacharacters.
func HasWildcard(s string) bool {
	return strings.ContainsAny(s, "*?")
}

// KSA parses "system:serviceaccount:<ns>:<name>".
func KSA(sub string) (ns, name string, ok bool) {
	const prefix = "system:serviceaccount:"
	if !strings.HasPrefix(sub, prefix) {
		return "", "", false
	}
	parts := strings.SplitN(strings.TrimPrefix(sub, prefix), ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// DescribeSubjectPattern explains in words what a wildcard subject matches.
func DescribeSubjectPattern(v string) string {
	switch {
	case v == "*":
		return "matches every subject"
	case strings.HasPrefix(v, "system:serviceaccount:*"):
		return "any namespace in the cluster"
	case strings.HasPrefix(v, "system:serviceaccount:") && strings.HasSuffix(v, ":*"):
		return "any service account in the namespace"
	case strings.HasPrefix(v, "spiffe://"):
		return "SPIFFE ID prefix match"
	case strings.HasPrefix(v, "repo:"):
		return "GitHub Actions subject pattern"
	default:
		return "pattern match"
	}
}

// Multi-tenant issuers: anyone with an account on the platform can mint a
// token for them, so trusts on them must constrain the subject.
var multiTenantIssuers = []string{
	"token.actions.githubusercontent.com",
	"gitlab.com",
	"app.terraform.io",
}

// IsMultiTenantIssuer reports whether issuer is a shared CI/SaaS issuer.
func IsMultiTenantIssuer(issuer string) bool {
	n := NormalizeIssuer(issuer)
	for _, mt := range multiTenantIssuers {
		if n == mt || strings.HasPrefix(n, mt+"/") {
			return true
		}
	}
	return false
}

// IsIdentityProviderIssuer reports whether issuer is a cloud identity
// provider's own token service (Entra ID, Google), which issues tokens for its
// managed identities and service accounts rather than for a cluster. Entra app
// registrations trust it for managed-identity-to-app federation, such as the
// agent identities Azure AI Foundry creates.
func IsIdentityProviderIssuer(issuer string) bool {
	n := NormalizeIssuer(issuer)
	return strings.HasPrefix(n, "login.microsoftonline.com/") || strings.HasPrefix(n, "sts.windows.net/") ||
		n == "accounts.google.com"
}

// Rule describes a check for report formats (SARIF, PolicyReport).
type Rule struct {
	ID       string
	Name     string // kebab-case slug
	Short    string
	Help     string
	Severity Severity // default severity
}

// Rules lists every check, in ID order.
var Rules = []Rule{
	{FED001, "unconstrained-subject", "Any identity from the issuer can assume the principal",
		"Constrain the token subject: an AWS 'sub' condition, a GCP attributeCondition or exact principal, or an exact Entra subject. Multi-tenant issuers (GitHub, GitLab, Terraform Cloud) without a subject condition trust every account on the platform.", SevCritical},
	{FED002, "broad-subject", "Trust matches a broad set of subjects",
		"Replace wildcards, namespace-wide or pool-wide grants with the exact subjects that need access.", SevHigh},
	{FED003, "unrestricted-audience", "Audience is not restricted",
		"Add an 'aud' condition so tokens minted for other relying parties are rejected.", SevMedium},
	{FED004, "shared-issuer", "Several clusters share one OIDC issuer",
		"Give each cluster (or environment) its own issuer and signing key, or a token from dev is accepted wherever prod is trusted.", SevHigh},
	{FED005, "broken-annotation", "Service account annotation points to a principal that does not trust it or no longer exists",
		"Fix the principal's trust or remove the stale annotation from the service account.", SevMedium},
	{FED006, "blast-radius", "Principal reachable from too many service accounts or namespaces",
		"Scope the trust to the workloads that need it; one principal per workload limits the impact of a compromised pod.", SevHigh},
	{FED007, "cross-cloud-audience", "Trust accepts an audience owned by another cloud",
		"Use a cloud-specific audience. Sharing one lets a token minted for one cloud be replayed against another.", SevMedium},
	{FED008, "orphan-issuer", "Trusted issuer matches no collected cluster or SPIRE server",
		"Collect the missing source, or remove the trust if the cluster is gone: a dangling self-hosted issuer URL can be re-registered by someone else.", SevMedium},
	{FED009, "namespace-wide-spiffe-entry", "SPIRE entry gives a cloud-capable SPIFFE ID to a whole namespace",
		"Add a k8s:sa (or pod) selector to the registration entry so only the intended workload receives the SVID.", SevHigh},
	{FED010, "privileged-federated-principal", "Federated principal holds admin or privilege-escalation permissions",
		"Give workload principals only the permissions they need. A federated principal that can administer its scope or grant itself more turns any trust weakness, or any compromised workload that can become it, into control of the account, project or subscription.", SevHigh},
}

// RuleByID returns the rule for an ID.
func RuleByID(id string) (Rule, bool) {
	for _, r := range Rules {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// Resource is the Kubernetes object a finding is about, when there is one.
type Resource struct {
	Cluster   string `json:"cluster,omitempty"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}
