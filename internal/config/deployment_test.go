package config

import (
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// full sets every key in the system design's table.
const full = `
database: {url_file: /s/db}
encryption: {key_file: /s/key}
valkey: {address: "valkey:6379", tls: false, ca: /s/valkey-ca, password_file: /s/valkey}
s3: {url: "https://s3.example:9000/work/scans?region=eu-west-2&addressing=virtual&ca=/s/s3-ca", credentials_file: /s/s3}
tls: {cert_file: /s/tls.crt, key_file: /s/tls.key}
web: {public_url: "https://scan.example"}
net:
  cluster_ranges: [10.42.0.0/16, 10.43.0.0/16]
  deny: [192.168.0.0/16, 203.0.113.7]
  allow: [192.168.99.0/24, repo.internal]
  allowed_hosts: ["*.example"]
  egress_ports: [443]
  allow_http: true
  allow_ip_literals: true
  ca: /s/net-ca
oidc: {issuer: "https://idp.example", client_id: chitonscan, client_secret_file: /s/oidc, groups_claim: groups, admin_groups: [ops, sec], account_admin_groups: [iam]}
admin: {password_file: /s/admin}
archive: {rar_command: /opt/unrar}
worker: {slots: 4, walk_checks: 8}
ingress: {uploads_max: 8}
log: {level: debug}
`

// minimal sets only the keys every role requires.
const minimal = `
database: {url_file: /s/db}
encryption: {key_file: /s/key}
valkey: {address: "valkey:6379", password_file: /s/valkey}
s3: {url: "http://seaweedfs:8333/work", credentials_file: /s/s3}
tls: {cert_file: /s/tls.crt, key_file: /s/tls.key}
web: {public_url: "https://scan.example"}
net: {cluster_ranges: [10.42.0.0/16]}
`

func TestDeploymentDecoding(t *testing.T) {
	d, err := parseDeployment([]byte(full), RoleWeb)
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string][2]any{
		"database.url_file":         {d.Database.URLFile, "/s/db"},
		"encryption.key_file":       {d.Encryption.KeyFile, "/s/key"},
		"valkey.address":            {d.Valkey.Address, "valkey:6379"},
		"valkey.tls":                {*d.Valkey.TLS, false},
		"valkey.ca":                 {d.Valkey.CA, "/s/valkey-ca"},
		"valkey.password_file":      {d.Valkey.PasswordFile, "/s/valkey"},
		"s3.credentials_file":       {d.S3.CredentialsFile, "/s/s3"},
		"tls.cert_file":             {d.TLS.CertFile, "/s/tls.crt"},
		"tls.key_file":              {d.TLS.KeyFile, "/s/tls.key"},
		"web.public_url":            {d.Web.PublicURL, "https://scan.example"},
		"net.allowed_hosts":         {d.Net.AllowedHosts, []string{"*.example"}},
		"net.egress_ports":          {d.Net.EgressPorts, []int{443}},
		"net.allow_http":            {d.Net.AllowHTTP, true},
		"net.allow_ip_literals":     {d.Net.AllowIPLiterals, true},
		"net.ca":                    {d.Net.CA, "/s/net-ca"},
		"oidc.issuer":               {d.OIDC.Issuer, "https://idp.example"},
		"oidc.client_id":            {d.OIDC.ClientID, "chitonscan"},
		"oidc.client_secret_file":   {d.OIDC.ClientSecretFile, "/s/oidc"},
		"oidc.groups_claim":         {d.OIDC.GroupsClaim, "groups"},
		"oidc.admin_groups":         {d.OIDC.AdminGroups, []string{"ops", "sec"}},
		"oidc.account_admin_groups": {d.OIDC.AccountAdminGroups, []string{"iam"}},
		"admin.password_file":       {d.Admin.PasswordFile, "/s/admin"},
		"archive.rar_command":       {d.Archive.RARCommand, "/opt/unrar"},
		"worker.slots":              {d.Worker.Slots, 4},
		"worker.walk_checks":        {d.Worker.WalkChecks, 8},
		"ingress.uploads_max":       {d.Ingress.UploadsMax, 8},
		"log.level":                 {d.Log.Level, "debug"},
		"s3.url":                    {d.S3Target, S3URL{TLS: true, Host: "s3.example", Port: 9000, Bucket: "work", Prefix: "scans", Region: "eu-west-2", Addressing: "virtual", CA: "/s/s3-ca"}},
		"net.cluster_ranges":        {d.ClusterNets, prefixes("10.42.0.0/16", "10.43.0.0/16")},
		"net.deny":                  {d.DenyNets, prefixes("192.168.0.0/16", "203.0.113.7/32")},
		"net.allow (ranges)":        {d.AllowNets, prefixes("192.168.99.0/24")},
		"net.allow (names)":         {d.AllowHosts, []string{"repo.internal"}},
	}
	for key, c := range checks {
		if !reflect.DeepEqual(c[0], c[1]) {
			t.Errorf("%s = %v, want %v", key, c[0], c[1])
		}
	}
}

func TestDeploymentDefaults(t *testing.T) {
	d, err := parseDeployment([]byte(minimal), RoleWorker)
	if err != nil {
		t.Fatal(err)
	}
	if d.Valkey.TLS != nil || d.Worker.Slots != 2 || d.Ingress.UploadsMax != 32 ||
		d.Log.Level != "info" || !slices.Equal(d.Net.EgressPorts, []int{80, 443, 8080, 8081, 8082, 8443}) {
		t.Errorf("defaults not filled: %+v", d)
	}
	if d.S3Target != (S3URL{Host: "seaweedfs", Port: 8333, Bucket: "work", Region: "us-east-1", Addressing: "path"}) {
		t.Errorf("s3.url = %+v", d.S3Target)
	}
	for _, a := range []string{"127.0.0.1", "169.254.169.254", "10.1.2.3", "172.20.0.1", "192.168.1.1", "100.64.0.1",
		"0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fd00::1", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1", "::ffff:192.168.0.1"} {
		if !slices.ContainsFunc(d.DenyNets, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr(a)) }) {
			t.Errorf("default net.deny lets %s through", a)
		}
	}
	for _, a := range []string{"8.8.8.8", "2001:4860:4860::8888", "::ffff:8.8.8.8"} {
		if slices.ContainsFunc(d.DenyNets, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr(a)) }) {
			t.Errorf("default net.deny denies %s", a)
		}
	}
}

func TestDeploymentRefusals(t *testing.T) {
	cases := []struct {
		name string
		role Role
		yaml string
		want string // in the error
	}{
		{"unknown key", RoleWorker, minimal + "valkey2: {}\n", `unknown field "valkey2"`},
		{"unknown nested key", RoleWorker, strings.Replace(minimal, "web: {", "web: {colour: red, ", 1), `unknown field "colour"`},
		{"parsed form as a key", RoleWorker, minimal + "S3Target: {}\n", `unknown field "S3Target"`},
		{"wrong type", RoleWorker, minimal + "worker: {slots: two}\n", "worker.slots"},
		{"web needs admin", RoleWeb, minimal, "admin.password_file is required"},
		{"zero slots", RoleWorker, minimal + "worker: {slots: 0}\n", "worker.slots must be at least 1"},
		{"zero walk checks", RoleWorker, minimal + "worker: {walk_checks: 0}\n", "worker.walk_checks must be at least 1"},
		{"bad level", RoleWorker, minimal + "log: {level: trace}\n", "log.level"},
		{"bad port", RoleWorker, strings.Replace(minimal, "net: {", "net: {egress_ports: [0], ", 1), "net.egress_ports"},
		{"bad range", RoleWorker, strings.Replace(minimal, "10.42.0.0/16", "10.42.0.0/33", 1), "net.cluster_ranges"},
		{"bad s3.url", RoleWorker, strings.Replace(minimal, "http://seaweedfs", "s3://seaweedfs", 1), "s3.url: the scheme"},
		{"bad trusted proxy", RoleWeb, strings.Replace(minimal, `web: {public_url: "https://scan.example"}`, `web: {public_url: "https://scan.example", trusted_proxies: [10.0.0.0/33]}`, 1) + "admin: {password_file: a}\n", "web.trusted_proxies"},
		{"status url without a scheme", RoleWeb, strings.Replace(minimal, `web: {public_url: "https://scan.example"}`, `web: {public_url: "https://scan.example", worker_status_url: "worker:8080/status"}`, 1) + "admin: {password_file: a}\n", "web.worker_status_url must be an http or https URL"},
		{"status url with another scheme", RoleWeb, strings.Replace(minimal, `web: {public_url: "https://scan.example"}`, `web: {public_url: "https://scan.example", ingress_status_url: "ftp://x/status"}`, 1) + "admin: {password_file: a}\n", "web.ingress_status_url must be an http or https URL"},
		{"unknown role", "scanner", minimal, "unknown role"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := parseDeployment([]byte(c.yaml), c.role)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %v, want one with %q", err, c.want)
			}
		})
	}
	for _, key := range []string{"database:", "encryption:", "s3:", "tls:", "web:", "net:"} {
		var kept []string
		for l := range strings.SplitSeq(minimal, "\n") {
			if !strings.HasPrefix(l, key) {
				kept = append(kept, l)
			}
		}
		for _, role := range []Role{RoleIngress, RoleWorker, RoleCopy} {
			if _, err := parseDeployment([]byte(strings.Join(kept, "\n")), role); err == nil || !strings.Contains(err.Error(), "required") {
				t.Errorf("%s without %s: error %v", role, key, err)
			}
		}
	}
}

// The copy worker's required keys are the worker's.
func TestDeploymentCopyWorker(t *testing.T) {
	if _, err := parseDeployment([]byte(minimal), RoleCopy); err != nil {
		t.Fatal(err)
	}
}

func TestS3URL(t *testing.T) {
	good := map[string]S3URL{
		"https://s3.example/b":              {TLS: true, Host: "s3.example", Bucket: "b", Region: "us-east-1", Addressing: "path"},
		"http://minio:9000/b/p/q/":          {Host: "minio", Port: 9000, Bucket: "b", Prefix: "p/q", Region: "us-east-1", Addressing: "path"},
		"https://[::1]:9000/b?region=x":     {TLS: true, Host: "::1", Port: 9000, Bucket: "b", Region: "x", Addressing: "path"},
		"https://h/b?addressing=virtual":    {TLS: true, Host: "h", Bucket: "b", Region: "us-east-1", Addressing: "virtual"},
		"https://h/b?ca=/etc/ca/bundle.pem": {TLS: true, Host: "h", Bucket: "b", Region: "us-east-1", Addressing: "path", CA: "/etc/ca/bundle.pem"},
	}
	for in, want := range good {
		got, err := ParseS3URL(in)
		if err != nil || got != want {
			t.Errorf("%s = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"s3://h/b", "ftp://h/b", "https://h", "https://h/", "https:///b", "https://u:p@h/b",
		"https://h/b#f", "https://h:0/b", "https://h:x/b", "https://h/b?addressing=dns", "https://h/b?token=1",
		"https://h/b?region=a&region=b", "https://h/b/../c", "https://h/b//c", "https://h/b/./c", "%"} {
		if _, err := ParseS3URL(in); err == nil {
			t.Errorf("%s: no error", in)
		}
	}
}

func TestNetAllowRanges(t *testing.T) {
	for allow, ok := range map[string]bool{
		"192.168.99.0/24":         true,
		"repo.internal":           true,
		"2001:db8::/32":           true,
		"127.0.0.1":               false,
		"169.254.169.254":         false,
		"fe80::/64":               false,
		"::1":                     false,
		"10.42.1.0/24":            false, // inside the cluster range
		"10.0.0.0/8":              false, // contains the cluster range
		"::ffff:127.0.0.1":        false,
		"::ffff:10.42.0.0/112":    false,
		"::/0":                    false,
		"::ffff:192.168.99.0/120": true,
	} {
		_, err := parseDeployment([]byte(strings.Replace(minimal, "net: {", "net: {allow: [\""+allow+"\"], ", 1)), RoleWorker)
		if (err == nil) != ok || err != nil && !strings.Contains(err.Error(), "net_allow_ranges") {
			t.Errorf("net.allow %s: error %v, want ok=%v", allow, err, ok)
		}
	}
}

func TestFilesReadable(t *testing.T) {
	dir := t.TempDir()
	keys := []string{"url_file", "key_file", "password_file", "credentials_file", "tls.crt", "tls.key", "oidc"}
	for _, k := range keys {
		if err := os.WriteFile(filepath.Join(dir, k), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file := func(name string) string { return filepath.Join(dir, name) }
	yaml := strings.NewReplacer(
		"/s/db", file("url_file"), "/s/key", file("key_file"), "/s/valkey", file("password_file"),
		"/s/s3", file("credentials_file"), "/s/tls.crt", file("tls.crt"), "/s/tls.key", file("tls.key"),
	).Replace(minimal)
	cfg := filepath.Join(dir, "config.yaml")
	write := func(s string) {
		if err := os.WriteFile(cfg, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	log := slog.New(slog.DiscardHandler)

	// admin.password_file is not read: it may be missing.
	write(yaml + "admin: {password_file: " + file("missing-admin") + "}\noidc: {client_secret_file: " + file("oidc") + "}\n")
	if _, err := LoadDeployment(cfg, RoleWeb, log); err != nil {
		t.Errorf("readable files: %v", err)
	}
	// Each file the role uses, missing in turn.
	for _, k := range []string{"url_file", "key_file", "password_file", "credentials_file", "tls.crt", "tls.key"} {
		write(strings.Replace(yaml, file(k), file(k)+".missing", 1))
		_, err := LoadDeployment(cfg, RoleIngress, log)
		if err == nil || !strings.Contains(err.Error(), "files_readable") || !strings.Contains(err.Error(), file(k)+".missing") {
			t.Errorf("missing %s: error %v", k, err)
		}
	}
	for _, extra := range []string{
		"oidc: {client_secret_file: " + file("missing-oidc") + "}\nadmin: {password_file: x}\n",
	} {
		write(yaml + extra)
		if _, err := LoadDeployment(cfg, RoleWeb, log); err == nil || !strings.Contains(err.Error(), "files_readable") {
			t.Errorf("%s: error %v", strings.TrimSpace(extra), err)
		}
	}
	write(strings.Replace(yaml, "valkey: {", "valkey: {ca: "+file("valkey-ca")+", ", 1))
	if _, err := LoadDeployment(cfg, RoleWorker, log); err == nil || !strings.Contains(err.Error(), "valkey.ca") {
		t.Errorf("missing valkey ca: error %v", err)
	}
	write(strings.Replace(yaml, "net: {", "net: {ca: "+file("net-ca")+", ", 1))
	if _, err := LoadDeployment(cfg, RoleWorker, log); err == nil || !strings.Contains(err.Error(), "net.ca") {
		t.Errorf("missing net ca: error %v", err)
	}
	write(strings.Replace(yaml, "/work", "/work?ca="+file("s3-ca"), 1))
	if _, err := LoadDeployment(cfg, RoleWorker, log); err == nil || !strings.Contains(err.Error(), "s3.url's ca") {
		t.Errorf("missing s3 ca: error %v", err)
	}
}

// The three settings of web's status page: the proxies it trusts, the two status URLs, and the CA for reading them.
func TestWebStatusSettings(t *testing.T) {
	yaml := strings.Replace(minimal, `web: {public_url: "https://scan.example"}`, `web: {public_url: "https://scan.example",
		trusted_proxies: [10.1.0.0/16, 192.0.2.9], ingress_status_url: "https://ingress:8443/status",
		worker_status_url: "http://worker:8080/status"}`, 1) + "admin: {password_file: /s/admin}\ntls: {ca_file: /s/ca}\n"
	yaml = strings.Replace(yaml, "tls: {cert_file: /s/tls.crt, key_file: /s/tls.key}\n", "", 1)
	yaml = strings.Replace(yaml, "tls: {ca_file: /s/ca}", "tls: {cert_file: /s/tls.crt, key_file: /s/tls.key, ca_file: /s/ca}", 1)
	d, err := parseDeployment([]byte(yaml), RoleWeb)
	if err != nil {
		t.Fatal(err)
	}
	if want := prefixes("10.1.0.0/16", "192.0.2.9/32"); !reflect.DeepEqual(d.TrustedNets, want) {
		t.Errorf("trusted %v, want %v", d.TrustedNets, want)
	}
	if d.Web.IngressStatusURL != "https://ingress:8443/status" || d.Web.WorkerStatusURL != "http://worker:8080/status" ||
		d.TLS.CAFile != "/s/ca" {
		t.Errorf("%+v %+v", d.Web, d.TLS)
	}
	// Not set: nothing is trusted, and the status page shows what it has no URL for as not configured.
	d, err = parseDeployment([]byte(minimal+"admin: {password_file: /s/admin}\n"), RoleWeb)
	if err != nil || len(d.TrustedNets) != 0 || d.Web.IngressStatusURL != "" || d.TLS.CAFile != "" {
		t.Errorf("defaults: %+v, %v", d, err)
	}
}

// tls.ca_file is read by web only, and only web is refused for it: the other roles do not use it.
func TestCAFileIsWebs(t *testing.T) {
	dir := t.TempDir()
	for _, k := range []string{"url_file", "key_file", "password_file", "credentials_file", "tls.crt", "tls.key"} {
		if err := os.WriteFile(filepath.Join(dir, k), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := func(n string) string { return filepath.Join(dir, n) }
	yaml := strings.NewReplacer("/s/db", f("url_file"), "/s/key", f("key_file"), "/s/valkey", f("password_file"),
		"/s/s3", f("credentials_file"), "/s/tls.crt", f("tls.crt"), "/s/tls.key", f("tls.key")).Replace(minimal)
	yaml = strings.Replace(yaml, "key_file: "+f("tls.key"), "key_file: "+f("tls.key")+", ca_file: "+f("missing-ca"), 1)
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte(yaml+"admin: {password_file: x}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	if _, err := LoadDeployment(cfg, RoleWeb, log); err == nil || !strings.Contains(err.Error(), "tls.ca_file") {
		t.Errorf("web with a missing ca_file: %v", err)
	}
	for _, r := range []Role{RoleIngress, RoleWorker} {
		if _, err := LoadDeployment(cfg, r, log); err != nil {
			t.Errorf("%s: %v", r, err)
		}
	}
}

func prefixes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func TestMigrateRole(t *testing.T) {
	const two = "database: {url_file: /s/db}\nencryption: {key_file: /s/key}\n"
	if _, err := parseDeployment([]byte(two), RoleMigrate); err != nil {
		t.Errorf("the two keys alone: %v", err)
	}
	for _, key := range []string{"database:", "encryption:"} {
		var kept []string
		for l := range strings.SplitSeq(two, "\n") {
			if !strings.HasPrefix(l, key) {
				kept = append(kept, l)
			}
		}
		if _, err := parseDeployment([]byte(strings.Join(kept, "\n")), RoleMigrate); err == nil || !strings.Contains(err.Error(), "required") {
			t.Errorf("without %s: error %v", key, err)
		}
	}

	// Only the two files it names are read.
	dir := t.TempDir()
	file := func(name string) string { return filepath.Join(dir, name) }
	for _, k := range []string{"url_file", "key_file"} {
		if err := os.WriteFile(file(k), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := file("config.yaml")
	load := func(yaml string) error {
		if err := os.WriteFile(cfg, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadDeployment(cfg, RoleMigrate, slog.New(slog.DiscardHandler))
		return err
	}
	ok := strings.NewReplacer("/s/db", file("url_file"), "/s/key", file("key_file")).Replace(two)
	if err := load(ok + "tls: {cert_file: " + file("missing") + "}\n"); err != nil {
		t.Errorf("a file migrate does not use, missing: %v", err)
	}
	for _, k := range []string{"url_file", "key_file"} {
		if err := load(strings.Replace(ok, file(k), file(k)+".missing", 1)); err == nil || !strings.Contains(err.Error(), "files_readable") {
			t.Errorf("missing %s: error %v", k, err)
		}
	}
}

// The administrator groups are off unless set, and refused where they could do nothing or match a claim by accident.
func TestDeploymentAdminGroups(t *testing.T) {
	d, err := parseDeployment([]byte(minimal+"admin: {password_file: x}\n"), RoleWeb)
	if err != nil || len(d.OIDC.AdminGroups) != 0 || len(d.OIDC.AccountAdminGroups) != 0 {
		t.Errorf("by default: %v, want both empty", err)
	}
	for oidc, want := range map[string]string{
		`{admin_groups: [ops]}`:                               "oidc.admin_groups needs oidc.groups_claim",
		`{account_admin_groups: [iam]}`:                       "oidc.account_admin_groups needs oidc.groups_claim",
		`{groups_claim: groups, admin_groups: [ops, ""]}`:     "oidc.admin_groups holds an empty value",
		`{groups_claim: groups, account_admin_groups: [" "]}`: "oidc.account_admin_groups holds an empty value",
	} {
		_, err := parseDeployment([]byte(minimal+"oidc: "+oidc+"\n"), RoleWorker)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", oidc, err, want)
		}
	}
}
