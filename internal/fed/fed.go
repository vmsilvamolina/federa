// Package fed holds the cloud-agnostic types shared by every federation analyzer.
package fed

import (
	"path"
	"strings"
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
func Glob(pattern, s string) bool {
	const sep = "\x00"
	p := strings.ReplaceAll(pattern, "/", sep)
	v := strings.ReplaceAll(s, "/", sep)
	p = strings.NewReplacer("[", `\[`, "]", `\]`, `\`, `\\`).Replace(p)
	ok, err := path.Match(p, v)
	return err == nil && ok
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
