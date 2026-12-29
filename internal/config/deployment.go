// Package config is the service's configuration: the deployment file, read at start, and the application
// configuration, read from the database through Source and reloaded when Notifier reports a change.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"
)

// Role is the role a pod runs.
type Role string

// The roles. RoleMigrate is not a server role: it is the role of the commands that run as chitond_migrate.
const (
	RoleIngress Role = "ingress"
	RoleWorker  Role = "worker"
	RoleWeb     Role = "web"
	RoleCopy    Role = "copy"
	RoleMigrate Role = "migrate"
)

// Deployment is the deployment configuration file.
type Deployment struct {
	Database struct {
		URLFile string `json:"url_file"`
	} `json:"database"`
	Encryption struct {
		KeyFile string `json:"key_file"`
	} `json:"encryption"`
	Valkey struct {
		Address      string `json:"address"`
		TLS          *bool  `json:"tls"` // nil means true
		CA           string `json:"ca"`  // file; empty means the system roots
		PasswordFile string `json:"password_file"`
	} `json:"valkey"`
	S3 struct {
		URL             string `json:"url"`
		CredentialsFile string `json:"credentials_file"`
	} `json:"s3"`
	Storage struct {
		CredentialsDir string `json:"credentials_dir"` // optional: the S3 keys of storage locations
	} `json:"storage"`
	TLS struct {
		CertFile string `json:"cert_file"`
		KeyFile  string `json:"key_file"`
		CAFile   string `json:"ca_file"` // optional: the cluster issuer's CA, for web's reads of other pods' /status only
	} `json:"tls"`
	Web struct {
		PublicURL        string   `json:"public_url"`
		IngressStatusURL string   `json:"ingress_status_url"` // optional
		WorkerStatusURL  string   `json:"worker_status_url"`  // optional
		TrustedProxies   []string `json:"trusted_proxies"`    // optional; the proxies in front of web
	} `json:"web"`
	Net struct {
		ClusterRanges   []string `json:"cluster_ranges"`
		Deny            []string `json:"deny"`
		Allow           []string `json:"allow"`
		AllowedHosts    []string `json:"allowed_hosts"`
		EgressPorts     []int    `json:"egress_ports"`
		AllowHTTP       bool     `json:"allow_http"`
		AllowIPLiterals bool     `json:"allow_ip_literals"`
		CA              string   `json:"ca"` // file; trusted as well as the system roots
	} `json:"net"`
	OIDC struct {
		Issuer           string `json:"issuer"`
		ClientID         string `json:"client_id"`
		ClientSecretFile string `json:"client_secret_file"`
		GroupsClaim      string `json:"groups_claim"`
		// Values of the groups claim that make a user an administrator (is_admin) or an account administrator
		// (is_account_admin). Both empty: no claim can.
		AdminGroups        []string `json:"admin_groups"`
		AccountAdminGroups []string `json:"account_admin_groups"`
	} `json:"oidc"`
	Admin struct {
		PasswordFile string `json:"password_file"`
	} `json:"admin"`
	Archive struct {
		RARCommand string `json:"rar_command"`
	} `json:"archive"`
	Worker struct {
		Slots      int `json:"slots"`
		WalkChecks int `json:"walk_checks"` // archive entries a walk checks at once
	} `json:"worker"`
	Ingress struct {
		UploadsMax int `json:"uploads_max"`
	} `json:"ingress"`
	Log struct {
		Level string `json:"level"`
	} `json:"log"`

	// Parsed forms, filled by LoadDeployment.
	S3Target    S3URL          `json:"-"`
	ClusterNets []netip.Prefix `json:"-"`
	// TrustedNets is web.trusted_proxies, parsed.
	TrustedNets []netip.Prefix `json:"-"`
	DenyNets    []netip.Prefix `json:"-"`
	AllowNets   []netip.Prefix `json:"-"`
	AllowHosts  []string       `json:"-"` // the host names in net.allow
}

// defaultDeny is net.deny's default: loopback, link-local, unspecified, multicast, broadcast and every private and
// shared range, with the IPv4-mapped forms of the IPv4 ones, and the NAT64 and 6to4 ranges, whose addresses reach the
// IPv4 address inside them.
var defaultDeny = func() []string {
	v4 := []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}
	deny := slices.Clone(v4)
	deny = append(deny, "::/128", "::1/128", "fe80::/10", "ff00::/8", "fc00::/7", "64:ff9b::/96", "64:ff9b:1::/48",
		"2002::/16")
	for _, p := range v4 {
		pr := netip.MustParsePrefix(p)
		deny = append(deny, netip.PrefixFrom(netip.AddrFrom16(pr.Addr().As16()), pr.Bits()+96).String())
	}
	return deny
}()

// alwaysDenied are the ranges net.allow may never re-allow, with net.cluster_ranges.
var alwaysDenied = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"),
}

func defaultDeployment() *Deployment {
	d := &Deployment{}
	d.Net.Deny = slices.Clone(defaultDeny)
	d.Net.EgressPorts = []int{80, 443, 8080, 8081, 8082, 8443}
	d.Worker.Slots = 2
	d.Worker.WalkChecks = 4
	d.Ingress.UploadsMax = 32
	d.Log.Level = "info"
	return d
}

// LoadDeployment reads the deployment file at path for role: it decodes it strictly over the defaults, checks the
// keys the role needs, parses s3.url and the network lists, applies the deployment rules, and checks that every file
// the role uses can be read. Errors name keys, never values.
func LoadDeployment(path string, role Role, log *slog.Logger) (*Deployment, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the path is CHITOND_CONFIG, set by the operator
	if err != nil {
		return nil, fmt.Errorf("config: reading the deployment file: %w", err)
	}
	d, err := parseDeployment(b, role)
	if err != nil {
		return nil, err
	}
	if err := d.checkFiles(role); err != nil {
		return nil, err
	}
	log.Debug("deployment configuration loaded", "path", path)
	return d, nil
}

// parseDeployment is LoadDeployment without reading files.
func parseDeployment(b []byte, role Role) (*Deployment, error) {
	if !slices.Contains([]Role{RoleIngress, RoleWorker, RoleWeb, RoleCopy, RoleMigrate}, role) {
		return nil, fmt.Errorf("config: unknown role %q", role)
	}
	d := defaultDeployment()
	if err := yaml.UnmarshalStrict(b, d); err != nil {
		return nil, fmt.Errorf("config: decoding the deployment file: %w", err)
	}
	var errs []error
	missing := func(key, value string) {
		if value == "" {
			errs = append(errs, fmt.Errorf("%s is required", key))
		}
	}
	missing("database.url_file", d.Database.URLFile)
	missing("encryption.key_file", d.Encryption.KeyFile)
	if role != RoleMigrate {
		missing("valkey.address", d.Valkey.Address)
		missing("valkey.password_file", d.Valkey.PasswordFile)
		missing("s3.url", d.S3.URL)
		missing("s3.credentials_file", d.S3.CredentialsFile)
		missing("tls.cert_file", d.TLS.CertFile)
		missing("tls.key_file", d.TLS.KeyFile)
		missing("web.public_url", d.Web.PublicURL)
		if len(d.Net.ClusterRanges) == 0 {
			errs = append(errs, errors.New("net.cluster_ranges is required"))
		}
	}
	if role == RoleWeb {
		missing("admin.password_file", d.Admin.PasswordFile)
	}
	if !slices.Contains([]string{"debug", "info", "warn", "error"}, d.Log.Level) {
		errs = append(errs, errors.New("log.level must be debug, info, warn or error"))
	}
	for key, n := range map[string]int{"worker.slots": d.Worker.Slots, "worker.walk_checks": d.Worker.WalkChecks,
		"ingress.uploads_max": d.Ingress.UploadsMax} {
		if n < 1 {
			errs = append(errs, fmt.Errorf("%s must be at least 1", key))
		}
	}
	for _, g := range []struct {
		key    string
		values []string
	}{{"oidc.admin_groups", d.OIDC.AdminGroups}, {"oidc.account_admin_groups", d.OIDC.AccountAdminGroups}} {
		if len(g.values) > 0 && d.OIDC.GroupsClaim == "" {
			errs = append(errs, fmt.Errorf("%s needs oidc.groups_claim", g.key))
		}
		if slices.ContainsFunc(g.values, func(v string) bool { return strings.TrimSpace(v) == "" }) {
			errs = append(errs, fmt.Errorf("%s holds an empty value", g.key))
		}
	}
	for _, p := range d.Net.EgressPorts {
		if p < 1 || p > 65535 {
			errs = append(errs, errors.New("net.egress_ports holds a number that is not a port"))
			break
		}
	}

	if d.S3.URL != "" {
		u, err := ParseS3URL(d.S3.URL)
		if err != nil {
			errs = append(errs, fmt.Errorf("s3.url: %w", err))
		}
		d.S3Target = u
	}
	var err error
	if d.ClusterNets, err = parsePrefixes("net.cluster_ranges", d.Net.ClusterRanges); err != nil {
		errs = append(errs, err)
	}
	if d.TrustedNets, err = parsePrefixes("web.trusted_proxies", d.Web.TrustedProxies); err != nil {
		errs = append(errs, err)
	}
	for key, raw := range map[string]string{"web.ingress_status_url": d.Web.IngressStatusURL,
		"web.worker_status_url": d.Web.WorkerStatusURL} {
		if raw == "" {
			continue
		}
		if u, err := url.Parse(raw); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("%s must be an http or https URL", key))
		}
	}
	if d.DenyNets, err = parsePrefixes("net.deny", d.Net.Deny); err != nil {
		errs = append(errs, err)
	}
	for _, a := range d.Net.Allow {
		if strings.Contains(a, "/") || isAddr(a) {
			p, err := parsePrefix(a)
			if err != nil {
				errs = append(errs, fmt.Errorf("net.allow: %w", err))
				continue
			}
			d.AllowNets = append(d.AllowNets, p)
		} else {
			d.AllowHosts = append(d.AllowHosts, a)
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("config: the deployment file: %w", errors.Join(errs...))
	}

	// Rule net_allow_ranges.
	for _, p := range d.AllowNets {
		v4 := ipv4Part(p)
		for _, never := range slices.Concat(alwaysDenied, d.ClusterNets) {
			if p.Overlaps(never) || v4.IsValid() && v4.Overlaps(never) {
				return nil, errors.New(
					"config: the deployment file: rule net_allow_ranges: " +
						"net.allow holds a range that overlaps loopback, link-local or net.cluster_ranges",
				)
			}
		}
	}
	return d, nil
}

// checkFiles applies rule files_readable: every file the role uses can be read, except admin.password_file. The
// migrate role uses only database.url_file and encryption.key_file.
func (d *Deployment) checkFiles(role Role) error {
	files := []struct{ key, path string }{
		{"database.url_file", d.Database.URLFile},
		{"encryption.key_file", d.Encryption.KeyFile},
	}
	if role != RoleMigrate {
		files = append(files, []struct{ key, path string }{
			{"valkey.password_file", d.Valkey.PasswordFile},
			{"valkey.ca", d.Valkey.CA},
			{"net.ca", d.Net.CA},
			{"s3.credentials_file", d.S3.CredentialsFile},
			{"s3.url's ca", d.S3Target.CA},
			{"tls.cert_file", d.TLS.CertFile},
			{"tls.key_file", d.TLS.KeyFile},
		}...)
	}
	if role == RoleWeb {
		files = append(files, struct{ key, path string }{"oidc.client_secret_file", d.OIDC.ClientSecretFile},
			struct{ key, path string }{"tls.ca_file", d.TLS.CAFile})
	}
	var errs []error
	for _, f := range files {
		if f.path == "" {
			continue
		}
		if _, err := os.ReadFile(f.path); err != nil {
			errs = append(errs, fmt.Errorf("rule files_readable: %s (%s) cannot be read: %w", f.key, f.path, errors.Unwrap(err)))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("config: the deployment file: %w", errors.Join(errs...))
	}
	return nil
}

var ipv4Mapped = netip.MustParsePrefix("::ffff:0.0.0.0/96")

// ipv4Part returns the IPv4 addresses an IPv6 range reaches through their IPv4-mapped forms, so they are compared with
// IPv4 ranges; the zero Prefix when it reaches none.
func ipv4Part(p netip.Prefix) netip.Prefix {
	switch {
	case !p.Addr().Is6() || !p.Overlaps(ipv4Mapped):
		return netip.Prefix{}
	case p.Bits() <= 96:
		return netip.MustParsePrefix("0.0.0.0/0")
	default:
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
}

func isAddr(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

// parsePrefix reads a prefix, or a bare address as a single-address prefix.
func parsePrefix(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, errors.New("an entry is not an address or a range")
		}
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, errors.New("an entry is not an address or a range")
	}
	return p.Masked(), nil
}

func parsePrefixes(key string, list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		p, err := parsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// S3URL is an S3 address, as s3.url and the url of a storage location give it:
// http(s)://host[:port]/bucket[/prefix], with optional region, addressing and ca parameters.
type S3URL struct {
	TLS        bool   // https
	Host       string // without the port
	Port       int    // 0: the scheme's default
	Bucket     string
	Prefix     string // without leading or trailing slashes; empty for none
	Region     string // default us-east-1
	Addressing string // path (default) or virtual
	CA         string // file holding the CA for the endpoint's certificate; empty means the system roots
}

// port is the port the address connects to.
func (u S3URL) port() int {
	switch {
	case u.Port != 0:
		return u.Port
	case u.TLS:
		return 443
	default:
		return 80
	}
}

// ParseS3URL reads an S3 address. Its errors name the part that is wrong, never the value.
func ParseS3URL(s string) (S3URL, error) {
	u, err := url.Parse(s)
	if err != nil {
		return S3URL{}, errors.New("not a URL")
	}
	out := S3URL{Region: "us-east-1", Addressing: "path"}
	switch u.Scheme {
	case "https":
		out.TLS = true
	case "http":
	default:
		return S3URL{}, errors.New("the scheme must be http or https")
	}
	if u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return S3URL{}, errors.New("credentials and fragments are not allowed")
	}
	out.Host = u.Hostname()
	if out.Host == "" {
		return S3URL{}, errors.New("the host is missing")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return S3URL{}, errors.New("the port is not a port")
		}
		out.Port = n
	}
	rest := strings.TrimPrefix(u.Path, "/")
	out.Bucket, out.Prefix, _ = strings.Cut(rest, "/")
	out.Prefix = strings.TrimSuffix(out.Prefix, "/")
	if out.Bucket == "" {
		return S3URL{}, errors.New("the bucket is missing")
	}
	if out.Prefix != "" && slices.ContainsFunc(strings.Split(out.Prefix, "/"), func(seg string) bool {
		return seg == "" || seg == "." || seg == ".."
	}) {
		return S3URL{}, errors.New("the prefix has an empty, . or .. segment")
	}
	for k, v := range u.Query() {
		if len(v) != 1 {
			return S3URL{}, fmt.Errorf("parameter %s is given more than once", k)
		}
		switch k {
		case "region":
			out.Region = v[0]
		case "addressing":
			if v[0] != "path" && v[0] != "virtual" {
				return S3URL{}, errors.New("addressing must be path or virtual")
			}
			out.Addressing = v[0]
		case "ca":
			out.CA = v[0]
		default:
			return S3URL{}, fmt.Errorf("unknown parameter %s", k)
		}
	}
	return out, nil
}
