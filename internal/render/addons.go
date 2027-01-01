package render

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/addonscript"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pki"
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of add-on findings.
const (
	addonsArgumentUnsafe                msg.Key = "render.addons.argumentUnsafe"
	addonsCatalogUnavailable            msg.Key = "render.addons.catalogUnavailable"
	addonsCertificateKeyUnresolved      msg.Key = "render.addons.certificateKeyUnresolved"
	addonsEntrypointUnsafe              msg.Key = "render.addons.entrypointUnsafe"
	addonsEnvironmentUnsafe             msg.Key = "render.addons.environmentUnsafe"
	addonsImageNotStaged                msg.Key = "render.addons.imageNotStaged"
	addonsInterfaceZoneRequired         msg.Key = "render.addons.interfaceZoneRequired"
	addonsManagementRequired            msg.Key = "render.addons.managementRequired"
	addonsNamedCertificateKeyUnresolved msg.Key = "render.addons.namedCertificateKeyUnresolved"
	addonsNotInCatalog                  msg.Key = "render.addons.notInCatalog"
	addonsPinUnavailable                msg.Key = "render.addons.pinUnavailable"
	addonsGrantsUnconfirmed             msg.Key = "render.addons.grantsUnconfirmed"
	addonsPodmanMissing                 msg.Key = "render.addons.podmanMissing"
	addonsSecretReferenceInvalid        msg.Key = "render.addons.secretReferenceInvalid"
	addonsSecretUnresolved              msg.Key = "render.addons.secretUnresolved"
	addonsSettingNotJSON                msg.Key = "render.addons.settingNotJSON"
	addonsSettingUnsafe                 msg.Key = "render.addons.settingUnsafe"
	addonsStagedIndexUnreadable         msg.Key = "render.addons.stagedIndexUnreadable"
	addonsUserMissing                   msg.Key = "render.addons.userMissing"
)

const (
	addonQuadletDir       = "/run/containers/systemd/"
	addonServiceDir       = "/run/systemd/system/"
	addonRuntimeDir       = "/run/andaru-addons/"
	addonBusSocketHostDir = "/run/andaru-addons/bus-socket"
	addonBusSocketContDir = "/run/andaru/bus-socket"
	addonBusSocketCont    = "/run/andaru/bus-socket/bus.sock"
	// The folder of pfBlockerNG Core's SPOA socket (packaging: tmpfiles.d and Core's unit), and where an add-on finds it.
	addonSPOAHostDir     = "/run/pfblockerng-spoa"
	addonSPOAContDir     = "/run/andaru/pfblockerng-spoa"
	addonSPOAPagesDir    = "/run/andaru/pfblockerng-pages"
	addonBusTokenContDir = "/run/andaru/bus"
	addonBusTokenCont    = "/run/andaru/bus/token"
	addonSecretsContDir  = "/run/andaru/secrets"
	addonCertsContDir    = "/run/andaru/certs"
	addonSettingsContDir = "/run/andaru/settings"
	addonSocketsContDir  = "/run/andaru/sockets"
)

// CertificateFiles are the files a certificate binding places in an add-on's certs directory, by file name, with
// their container paths' environment variables: split is NAME.crt (certificate and chain) and NAME.key, bundle is
// NAME.pem (certificate, chain and key), and a trust binding (no format) is NAME.crt holding the certificate alone,
// never its chain, which would be trusted with it. A trust anchor's files never carry its chain: a trust reference in a
// list reads the cert-ID.crt a keyed one shares, and a root needs no chain. cert-sync writes the same files when a
// certificate is renewed.
func CertificateFiles(b *addon.Binding, certPEM, chainPEM, key string) (files map[string]string, env map[string]string) {
	upper := strings.ToUpper(b.Name)
	chain := strings.TrimRight(certPEM, "\n") + "\n"
	if b.Format != "" && strings.TrimSpace(chainPEM) != "" && !TrustAnchor(certPEM) {
		chain += strings.TrimRight(chainPEM, "\n") + "\n"
	}
	key = strings.TrimRight(key, "\n") + "\n"
	files, env = map[string]string{}, map[string]string{}
	set := func(name, content, generated, extra string) {
		files[name] = content
		env["ANDARU_CERT_"+upper+"_"+generated] = addonCertsContDir + "/" + name
		if extra != "" {
			env[extra] = addonCertsContDir + "/" + name
		}
	}
	switch b.Format {
	case addon.BindFormatBundle:
		set(b.Name+".pem", chain+key, "BUNDLE", b.BundleEnv)
	case addon.BindFormatSplit:
		set(b.Name+".crt", chain, "CERT", b.CertEnv)
		set(b.Name+".key", key, "KEY", b.KeyEnv)
	default:
		set(b.Name+".crt", chain, "CERT", b.CertEnv)
	}
	return files, env
}

// ListCertificateFiles are the files of a certificate a settings list names, by file name: cert-ID.crt and
// cert-ID.key, as a split binding writes them, and cert-ID.pem, as a bundle binding does. Without key, only trust
// references name it, and only cert-ID.crt is placed.
func ListCertificateFiles(id, certPEM, chainPEM, key string, withKey bool) map[string]string {
	if !withKey {
		files, _ := CertificateFiles(&addon.Binding{Name: "cert-" + id}, certPEM, chainPEM, "")
		return files
	}
	files, _ := CertificateFiles(&addon.Binding{Name: "cert-" + id, Format: addon.BindFormatSplit}, certPEM, chainPEM, key)
	bundle, _ := CertificateFiles(&addon.Binding{Name: "cert-" + id, Format: addon.BindFormatBundle}, certPEM, chainPEM, key)
	maps.Copy(files, bundle)
	return files
}

// keyedCertificateFiles is CertificateFiles with the certificate's key, which a trust binding leaves out.
func keyedCertificateFiles(b *addon.Binding, certPEM, chainPEM string, key secret.SecretValue) (files, env map[string]string) {
	return CertificateFiles(b, certPEM, chainPEM, string(key))
}

// listCertificateFiles is ListCertificateFiles, with the certificate's key only where the list places it.
func listCertificateFiles(id, certPEM, chainPEM string, key secret.SecretValue, withKey bool) map[string]string {
	if !withKey {
		return ListCertificateFiles(id, certPEM, chainPEM, "", false)
	}
	return ListCertificateFiles(id, certPEM, chainPEM, string(key), true)
}

// TrustAnchor says whether certPEM is one certificate that is its own root, which a trust reference may name: a root
// CA or a self-signed certificate. The render and cert-sync check it before placing a trust file.
func TrustAnchor(certPEM string) bool {
	_, cert, err := pki.Inspect([]byte(certPEM))
	return err == nil && pki.SelfSigned(cert)
}

// CertificateAuthority says whether certPEM is one CA certificate, which OpenVPN and IPsec verify peers against: not a
// self-signed certificate added as a trust anchor (#490). cert-sync checks it before placing a VPN's CA.
func CertificateAuthority(certPEM string) bool {
	info, _, err := pki.Inspect([]byte(certPEM))
	return err == nil && info.IsCA
}

// listCert is a certificate the settings lists name: the path of the first setting that names it, and whether any
// reference to it places its key.
type listCert struct {
	path      string
	placesKey bool
}

// addonListRefs collects what a settings list's rows name: the certificates, placed once each, and places each
// row's secret, returning its container path, or false when it is unresolved.
type addonListRefs struct {
	certs  map[string]listCert
	secret func(ref map[string]any, path string) (string, bool)
}

// addonListJSON is a settings list as its JSON file holds it: each certificate a row names becomes its ID and its
// files' container paths, and each secret its file's container path. path is the list's settings path.
func addonListJSON(items []addon.Property, v any, refs *addonListRefs, listPath, path string) []any {
	rows, _ := v.([]any)
	out := make([]any, len(rows))
	for i, r := range rows {
		row, _ := r.(map[string]any)
		row = maps.Clone(row)
		rowPath := fmt.Sprintf("%s/%d", path, i)
		for _, item := range items {
			switch item.Type {
			case addon.TypeCertificateReference:
				if id, ok := row[item.Name].(string); ok {
					c, seen := refs.certs[id]
					if !seen {
						c.path = listPath
					}
					c.placesKey = c.placesKey || item.Format != addon.FormatTrust
					refs.certs[id] = c
					base := addonCertsContDir + "/cert-" + id
					if item.Format == addon.FormatTrust {
						row[item.Name] = map[string]string{"id": id, "cert": base + ".crt"}
					} else {
						row[item.Name] = map[string]string{"id": id, "cert": base + ".crt", "key": base + ".key", "bundle": base + ".pem"}
					}
				}
			case addon.TypeSecretReference:
				if ref, ok := row[item.Name].(map[string]any); ok {
					if file, ok := refs.secret(ref, rowPath+"/"+item.Name); ok {
						row[item.Name] = map[string]string{"file": file}
					} else {
						delete(row, item.Name)
					}
				}
			case addon.TypeObjectList: // an unset nested list is written empty, as a top-level one is
				row[item.Name] = addonListJSON(item.Items, row[item.Name], refs, listPath, rowPath+"/"+item.Name)
			}
		}
		out[i] = row
	}
	return out
}

func addonContainerPath(slug string) string {
	return addonQuadletDir + "andaru-addon-" + slug + ".container"
}

// addonServicePath is a rootless add-on's unit, which runs Podman as the add-on's user.
func addonServicePath(slug string) string {
	return addonServiceDir + addonServiceName(slug)
}

func addonEnvPath(slug string) string {
	return addonRuntimeDir + slug + "/andaru-addon-" + slug + ".env"
}

func addonSecretFileName(slug, name string) string {
	return "andaru-addon-" + slug + "-" + name + ".secret"
}

// addonItemSecretFileName is the file of a secret a settings list's row holds, named after its stored name: "item-"
// keeps it apart from a binding's, whose name has no hyphen.
func addonItemSecretFileName(slug, name string) string {
	return addonSecretFileName(slug, "item-"+name)
}

func addonSecretHostPath(slug, name string) string {
	return addonRuntimeDir + slug + "/secrets/" + addonSecretFileName(slug, name)
}

func addonGrantedBusHash(g addonBusGrants) (string, bool) {
	var pub, sub []string
	for topic, state := range g.Publish {
		if state == "granted" {
			pub = append(pub, topic)
		}
	}
	for topic, state := range g.Subscribe {
		if state == "granted" {
			sub = append(sub, topic)
		}
	}
	if len(pub) == 0 && len(sub) == 0 {
		return "", false
	}
	slices.Sort(pub)
	slices.Sort(sub)
	h := sha256.New()
	for _, topic := range pub {
		h.Write([]byte("p:"))
		h.Write([]byte(topic))
		h.Write([]byte{0})
	}
	for _, topic := range sub {
		h.Write([]byte("s:"))
		h.Write([]byte(topic))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

// addons renders, for enabled add-ons, a service that runs a rootless add-on as its user (or a Quadlet .container for
// one with system access), .env, and .secret files, and emits
// blocking findings if Podman is absent, an enabled add-on's pinned digest is unstaged,
// a secret is unresolved, or any bound value contains unsafe control characters.
func (r *renderer) addons() {
	emittedMgmtRequired := false
	for i, a := range r.d.Addons {
		if !a.Enabled {
			continue
		}
		basePath := fmt.Sprintf("/addons/%d", i)
		if r.In.Catalog == nil {
			r.find("error", "ADDON_NOT_IN_CATALOG", basePath+"/id", msg.New(addonsCatalogUnavailable).With(map[string]any{"id": a.ID}))
			continue
		}
		// A restored add-on that waits for its grants does not run, and stops nothing else (#1167).
		if waits := r.In.Catalog.GrantsUnconfirmed(a.ID); len(waits) > 0 {
			r.find("warning", "ADDON_GRANTS_UNCONFIRMED", basePath+"/id", msg.New(addonsGrantsUnconfirmed).With(map[string]any{"id": a.ID, "grants": strings.Join(waits, ", ")}))
			continue
		}
		if r.In.Catalog.PinUnavailable(a.ID) {
			r.find("error", "ADDON_PIN_UNAVAILABLE", basePath+"/id", msg.New(addonsPinUnavailable).With(map[string]any{"id": a.ID}))
			continue
		}
		m, ok := r.In.Catalog.ByID(a.ID)
		if !ok {
			r.find("error", "ADDON_NOT_IN_CATALOG", basePath+"/id", msg.New(addonsNotInCatalog).With(map[string]any{"id": a.ID}))
			continue
		}
		if !r.In.Facts.PodmanTool {
			r.find("error", "TOOL_MISSING", basePath, msg.New(addonsPodmanMissing))
		}
		if r.In.Facts.StagedImagesErr != "" {
			r.find("error", "ADDON_STAGED_STATE_UNREADABLE", basePath, msg.New(addonsStagedIndexUnreadable).With(map[string]any{"error": r.In.Facts.StagedImagesErr}))
		} else if !slices.Contains(r.In.Facts.StagedImages, addon.StagedKeyOf(m)) {
			r.find("error", "ADDON_IMAGE_NOT_STAGED", basePath, msg.New(addonsImageNotStaged).With(map[string]any{"name": m.Name, "version": m.Version}))
		} else if _, ok := r.In.Facts.AddonUsers[m.Slug]; !ok && m.SystemAccess == nil {
			// Staging creates the user, so this is a user removed by hand or left without its subordinate IDs.
			r.find("error", "ADDON_USER_MISSING", basePath, msg.New(addonsUserMissing).With(map[string]any{"name": m.Name}))
		}
		r.renderAddon(i, a, m, &emittedMgmtRequired)
	}
}

// stripSecretViews is settings without the fields a secret's read view adds (isSet, updatedAt and version), at the
// top level and in settings lists' rows; any other unknown field still fails the strict validator.
func stripSecretViews(props []addon.Property, settings map[string]any) map[string]any {
	out := maps.Clone(settings)
	for _, prop := range props {
		switch prop.Type {
		case addon.TypeSecretReference:
			if ref, ok := out[prop.Name].(map[string]any); ok {
				ref = maps.Clone(ref)
				delete(ref, "isSet")
				delete(ref, "updatedAt")
				delete(ref, "version")
				out[prop.Name] = ref
			}
		case addon.TypeObjectList:
			if rows, ok := out[prop.Name].([]any); ok {
				rows = slices.Clone(rows)
				for i, r := range rows {
					if row, ok := r.(map[string]any); ok {
						rows[i] = stripSecretViews(prop.Items, row)
					}
				}
				out[prop.Name] = rows
			}
		}
	}
	return out
}

type renderedAddonSecret struct {
	hostPath string
	real     string
}

func hasUnsafeDirectiveChar(s string) bool {
	return strings.ContainsRune(s, 0) || strings.ContainsAny(s, "\r\n")
}

func (r *renderer) renderAddon(idx int, a addonEntry, m *addon.Manifest, emittedMgmtRequired *bool) {
	basePath := fmt.Sprintf("/addons/%d", idx)
	sources := []string{basePath}

	// Validate settings and required interface/filter invariants fail-closed at render/apply time so
	// restored or manually modified declarations can never bypass manifest constraints, while still
	// reporting all blocking findings together before refusing file emission.
	unsafe := false
	zones := make(map[string]bool, len(r.d.Zones))
	for _, z := range r.d.Zones {
		zones[z.ID] = true
	}
	certs := make(map[string]certificate, len(r.d.PKI.Certificates))
	valid := make(map[string]bool, len(r.d.PKI.Certificates))
	// A trust reference may name a root CA or a self-signed certificate, self-signed either way: CA and certificate
	// IDs never collide.
	for _, c := range slices.Concat(r.d.PKI.Certificates, r.d.PKI.CAs) {
		certs[c.ID], valid[c.ID] = c, TrustAnchor(c.CertPEM)
	}
	// An apply renders the saved state's read view, whose secrets also carry isSet, updatedAt and version; drop
	// only those, so any other unknown field still fails the strict validator.
	raw := stripSecretViews(m.Properties, a.Settings)
	settings, valErrs := addon.ValidateSettings(m, raw, zones, valid)
	if len(valErrs) > 0 {
		for _, fe := range valErrs {
			r.result.Findings = append(r.result.Findings, Finding{Severity: "error", Code: "ADDON_SETTING_INVALID", Path: basePath + "/settings" + fe.Path, Message: fe.Message, Key: fe.Key, Params: fe.Params})
		}
		unsafe = true
	}
	boundZones := make(map[string]string, len(a.Interfaces))
	for _, ifc := range a.Interfaces {
		boundZones[ifc.Name] = ifc.Zone
	}
	// A rootless add-on shares the host's network: only the packet filter's output rules keep it off the box.
	needsFilter := m.SystemAccess == nil
	for _, spec := range m.Interfaces {
		if !spec.ZoneRequired {
			continue
		}
		needsFilter = true
		if z := boundZones[spec.Name]; z == "" || !zones[z] {
			r.find("error", "ADDON_INTERFACE_UNBOUND", basePath+"/interfaces", msg.New(addonsInterfaceZoneRequired).With(map[string]any{"name": spec.Name}))
			unsafe = true
		}
	}
	if needsFilter && !r.d.filtered() {
		if !*emittedMgmtRequired {
			r.find("error", "MANAGEMENT_REQUIRED", "/management", msg.New(addonsManagementRequired))
			*emittedMgmtRequired = true
		}
		unsafe = true
	}

	envMap := map[string]string{
		"ANDARU_ADDON_ID":   m.ID,
		"ANDARU_ADDON_SLUG": m.Slug,
	}
	for _, st := range m.Storage {
		envMap["ANDARU_STORAGE_"+strings.ToUpper(st.Name)] = st.MountPath
	}
	for k, v := range m.Runtime.Env {
		envMap[k] = v
	}

	var execArgs []string
	var secrets, certFiles, settingsFiles []renderedAddonSecret
	certPaths := map[string]map[string]string{} // every certificate placed, by ID: its files' container paths
	secretPaths := map[string]string{}          // every secret placed, by its stored name: its file's container path
	listRefs := &addonListRefs{certs: map[string]listCert{}, secret: func(ref map[string]any, path string) (string, bool) {
		name, _ := ref["secret"].(string)
		unresolved, _ := ref["unresolved"].(bool)
		value, ok := r.In.AddonSecrets[a.ID][name]
		if name == "" || unresolved || !ok {
			r.find("error", "SECRET_UNRESOLVED", path, msg.New(addonsSecretUnresolved))
			return "", false
		}
		file := addonItemSecretFileName(m.Slug, name)
		if _, placed := secretPaths[name]; !placed {
			secrets = append(secrets, renderedAddonSecret{hostPath: addonRuntimeDir + m.Slug + "/secrets/" + file, real: value})
		}
		secretPaths[name] = addonSecretsContDir + "/" + file
		return secretPaths[name], true
	}}
	placeCert := func(id string, files map[string]string) {
		for _, name := range slices.Sorted(maps.Keys(files)) {
			certFiles = append(certFiles, renderedAddonSecret{hostPath: addonRuntimeDir + m.Slug + "/certs/" + name, real: files[name]})
			if certPaths[id] == nil {
				certPaths[id] = map[string]string{}
			}
			certPaths[id][name] = addonCertsContDir + "/" + name
		}
	}

	for _, prop := range m.Properties {
		// ValidateSettings materialized the defaults of visible settings; one still missing is unset or hidden.
		val, present := settings[prop.Name]
		if !present { // an unset list or text is written empty, so the add-on always finds its file
			switch prop.Type {
			case addon.TypeObjectList:
				val = []any{}
			case addon.TypeText:
				val = ""
			default:
				continue
			}
		}
		propPath := basePath + "/settings/" + prop.Name

		if prop.Type == addon.TypeSecretReference {
			secMap, ok := val.(map[string]any)
			if !ok {
				r.find("error", "SECRET_UNRESOLVED", propPath, msg.New(addonsSecretReferenceInvalid))
				continue
			}
			secName, _ := secMap["secret"].(string)
			unresolved, _ := secMap["unresolved"].(bool)
			secVal, hasVal := r.In.AddonSecrets[a.ID][secName]
			if secName == "" || unresolved || !hasVal {
				r.find("error", "SECRET_UNRESOLVED", propPath, msg.New(addonsSecretUnresolved))
				continue
			}
			if prop.Binding != nil && prop.Binding.Type == addon.BindFile {
				fileName := addonSecretFileName(m.Slug, prop.Binding.Name)
				contPath := addonSecretsContDir + "/" + fileName
				secrets = append(secrets, renderedAddonSecret{
					hostPath: addonSecretHostPath(m.Slug, prop.Binding.Name),
					real:     secVal,
				})
				secretPaths[secName] = contPath
				envMap["ANDARU_SECRET_"+strings.ToUpper(prop.Binding.Name)+"_FILE"] = contPath
				if prop.Binding.Env != "" {
					envMap[prop.Binding.Env] = prop.Binding.Prefix + contPath
				}
			}
			continue
		}

		if prop.Type == addon.TypeCertificateReference {
			id, _ := val.(string)
			var key secret.SecretValue
			hasKey := true // only trusted: its key is not placed
			if prop.Format != addon.FormatTrust {
				key, hasKey = r.In.CertificateKeys[id]
			}
			if !hasKey {
				r.find("error", "CERTIFICATE_UNRESOLVED", propPath, msg.New(addonsCertificateKeyUnresolved))
				unsafe = true
				continue
			}
			files, env := keyedCertificateFiles(prop.Binding, certs[id].CertPEM, certs[id].ChainPEM, key)
			placeCert(id, files)
			maps.Copy(envMap, env)
			continue
		}
		if prop.Binding != nil && prop.Binding.Type == addon.BindFile && prop.Binding.Format == addon.BindFormatJSON {
			if prop.Type == addon.TypeObjectList {
				val = addonListJSON(prop.Items, val, listRefs, propPath, propPath)
			}
			raw, err := json.Marshal(val)
			if err != nil {
				r.find("error", "ADDON_SETTING_INVALID", propPath, msg.New(addonsSettingNotJSON))
				unsafe = true
				continue
			}
			settingsFiles = append(settingsFiles, renderedAddonSecret{hostPath: addonRuntimeDir + m.Slug + "/settings/" + prop.Binding.Name + ".json", real: string(raw) + "\n"})
			continue
		}
		if prop.Binding == nil {
			// Scripts read unbound settings: the certificates their lists name are placed for them too.
			if prop.Type == addon.TypeObjectList && m.Scripts != nil {
				addonListJSON(prop.Items, val, listRefs, propPath, propPath)
			}
			continue
		}
		if !bindAddonProperty(prop, val, envMap, &execArgs) {
			r.find("error", "ADDON_SETTING_INVALID", propPath, msg.New(addonsSettingUnsafe))
			unsafe = true
		}
	}

	for _, id := range slices.Sorted(maps.Keys(listRefs.certs)) {
		c := listRefs.certs[id]
		key, hasKey := r.In.CertificateKeys[id]
		if c.placesKey && !hasKey {
			r.find("error", "CERTIFICATE_UNRESOLVED", c.path, msg.New(addonsNamedCertificateKeyUnresolved).With(map[string]any{"id": id}))
			unsafe = true
			continue
		}
		placeCert(id, listCertificateFiles(id, certs[id].CertPEM, certs[id].ChainPEM, key, c.placesKey))
	}

	// Ports: the descriptor map in the environment and in ports.json, beside the settings.
	var socketUnits []addonSocketUnit
	if len(a.Ports) > 0 {
		units, problems := r.addonSocketUnits(idx, a, m)
		for _, f := range problems {
			r.result.Findings = append(r.result.Findings, f)
			unsafe = true
		}
		socketUnits = units
		addonPortEnv(a, units, envMap)
		settingsFiles = append(settingsFiles, renderedAddonSecret{hostPath: addonRuntimeDir + m.Slug + "/settings/ports.json", real: addonPortsJSON(units)})
	}

	// Scripts: render's files join the settings directory, and the handlers' scripts and context the generation. Invalid
	// settings are no input for a script.
	var bundle []byte
	if m.Scripts != nil && len(valErrs) == 0 {
		files, b, ok := r.addonScripts(basePath, m, a, settings, envMap, certPaths, secretPaths, settingsFiles)
		unsafe = unsafe || !ok
		settingsFiles = append(settingsFiles, files...)
		bundle = b
	}

	// Defense-in-depth: never emit Quadlet or env files if any env value or CLI word contains NUL or newlines.
	for _, k := range slices.Sorted(maps.Keys(envMap)) {
		if hasUnsafeDirectiveChar(k) || hasUnsafeDirectiveChar(envMap[k]) {
			r.find("error", "ADDON_SETTING_INVALID", basePath, msg.New(addonsEnvironmentUnsafe).With(map[string]any{"name": k}))
			unsafe = true
		}
	}
	var combinedExec []string
	if len(m.Runtime.Command) > 0 {
		if hasUnsafeDirectiveChar(m.Runtime.Command[0]) {
			r.find("error", "ADDON_SETTING_INVALID", basePath, msg.New(addonsEntrypointUnsafe))
			unsafe = true
		}
		combinedExec = append(combinedExec, m.Runtime.Command[1:]...)
	}
	combinedExec = append(combinedExec, m.Runtime.Args...)
	combinedExec = append(combinedExec, execArgs...)
	for _, arg := range combinedExec {
		if hasUnsafeDirectiveChar(arg) {
			r.find("error", "ADDON_SETTING_INVALID", basePath, msg.New(addonsArgumentUnsafe))
			unsafe = true
		}
	}
	if unsafe {
		return
	}

	busGrantsHash, hasBus := addonGrantedBusHash(a.BusGrants)
	if hasBus {
		envMap["ANDARU_BUS_SOCKET"] = addonBusSocketCont
		envMap["ANDARU_BUS_TOKEN_FILE"] = addonBusTokenCont
	}

	// Render secret files (0400, redacted in preview Content, raw value in Real).
	for _, sf := range append(secrets, certFiles...) {
		r.result.Files = append(r.result.Files, File{
			Path:    sf.hostPath,
			Mode:    "0400",
			Secret:  true,
			Content: redacted + "\n",
			real:    sf.real,
			Sources: slices.Clone(sources),
		})
	}

	// Settings lists (0400, readable in preview: they hold no secret, only certificates' container paths).
	for _, sf := range settingsFiles {
		r.file(sf.hostPath, "0400", sf.real, slices.Clone(sources))
	}

	if bundle != nil {
		r.file(addonscript.BundlePath(m.Slug), "0600", string(bundle), slices.Clone(sources))
	}

	// Render Podman --env-file (0600, literal KEY=VALUE lines; Podman does not strip quotes).
	envPath := addonEnvPath(m.Slug)
	r.file(envPath, "0600", formatEnvFile(envMap), slices.Clone(sources))

	// Build Quadlet .container unit.
	var header strings.Builder
	if hasBus {
		// Embed a deterministic digest of granted bus topics so changing any grant changes the rendered unit hash
		// and restarts the add-on container cleanly on apply.
		fmt.Fprintf(&header, "# andaru-bus-grants: %s\n", busGrantsHash)
	}
	if m.Health != nil && m.Health.Endpoint != "" {
		if ei := slices.IndexFunc(m.Endpoints, func(ep addon.EndpointSpec) bool { return ep.Name == m.Health.Endpoint }); ei >= 0 {
			ep := m.Endpoints[ei]
			port, _ := m.EndpointPort(ep.Name, settings)
			expected := deref(m.Health.ExpectedStatus, 200)
			fmt.Fprintf(&header, "# andaru-health-url: %s://127.0.0.1:%d%s %d\n", ep.Protocol, port, m.Health.Path, expected)
			if m.Health.TimeoutSeconds > 0 {
				fmt.Fprintf(&header, "# andaru-health-timeout: %d\n", m.Health.TimeoutSeconds)
			}
			if m.Health.StartPeriodSeconds > 0 {
				fmt.Fprintf(&header, "# andaru-health-start-period: %d\n", m.Health.StartPeriodSeconds)
			}
		}
	}

	stateDir := cmp.Or(r.In.StateDir, "/var/lib/andaru/engine")
	safeModeNext := filepath.Join(stateDir, "safe-mode-next")

	conditions := []string{
		"ConditionPathExists=!/run/andaru-boot/safe-mode",
		"ConditionPathExists=!" + safeModeNext,
		"ConditionPathExists=!/run/andaru-boot/addons-held",
		"ConditionKernelCommandLine=!andaru.safe=1",
	}
	unitLines := append([]string{
		"Description=Andaru Add-on: " + sanitizeUnitLine(m.Name),
		"After=andaru-network-boot.service systemd-networkd.service andaru-engine.service",
	}, conditions...)

	// Mounts as Podman's -v and Quadlet's Volume= take them. Everything an add-on keeps is under its state directory.
	var volumes []string
	for _, st := range m.Storage {
		opts := "Z,U"
		if st.ReadOnly {
			opts = "ro,Z,U"
		}
		volumes = append(volumes, fmt.Sprintf("%s/%s:%s:%s", addon.Home(m.Slug), st.Name, st.MountPath, opts))
	}
	if len(secrets) > 0 {
		volumes = append(volumes, fmt.Sprintf("%s%s/secrets:%s:ro,Z,U", addonRuntimeDir, m.Slug, addonSecretsContDir))
	}
	if len(certFiles) > 0 {
		volumes = append(volumes, fmt.Sprintf("%s%s/certs:%s:ro,Z,U", addonRuntimeDir, m.Slug, addonCertsContDir))
	}
	if len(settingsFiles) > 0 {
		volumes = append(volumes, fmt.Sprintf("%s%s/settings:%s:ro,Z,U", addonRuntimeDir, m.Slug, addonSettingsContDir))
	}
	if len(m.Sockets) > 0 {
		// Its runtime directory, which systemd creates for each start: the add-on makes its sockets there.
		volumes = append(volumes, fmt.Sprintf("%s/sockets:%s:Z,U", addon.RuntimeDir(m.Slug), addonSocketsContDir))
	}
	if hasBus {
		volumes = append(volumes, fmt.Sprintf("%s%s/bus:%s:ro,Z,U", addonRuntimeDir, m.Slug, addonBusTokenContDir))
		volumes = append(volumes, fmt.Sprintf("%s:%s:ro,z", addonBusSocketHostDir, addonBusSocketContDir))
	}

	stopSec := deref(m.Runtime.StopTimeoutSeconds, 5)
	serviceLines := []string{
		"Restart=on-failure",
		"RestartSec=5",
		// Allow 10s beyond Podman's StopTimeout so podman stop finishes container cleanup before systemd SIGKILLs it.
		fmt.Sprintf("TimeoutStopSec=%d", stopSec+10),
		// systemd counts the unit's IP traffic, the only per-add-on network figure with the host network (metrics).
		"IPAccounting=yes",
		// The journal's name for the container's output, which reaches it as this unit's (--log-driver=passthrough):
		// systemd's default is the name of the program the unit runs, podman (systemd.exec(5)).
		"SyslogIdentifier=" + addonLogIdentifier(m.Slug),
	}

	if m.SystemAccess == nil {
		r.renderAddonSockets(m, socketUnits, conditions, sources)
		r.file(addonServicePath(m.Slug), "0644", header.String()+addonRootlessUnit(m, unitLines, serviceLines, volumes, envPath, combinedExec, stopSec, socketUnits), sources)
		return
	}

	containerLines := []string{
		"Image=" + m.Runtime.Image,
		"Pull=never",
		"Network=host",
		"NoNewPrivileges=true",
		"DropCapability=ALL",
		fmt.Sprintf("StopTimeout=%d", stopSec),
	}
	for _, capName := range m.Runtime.Capabilities {
		containerLines = append(containerLines, "AddCapability="+capName)
	}
	for _, dev := range m.Runtime.Devices {
		containerLines = append(containerLines, "AddDevice="+dev)
	}
	for _, v := range volumes {
		containerLines = append(containerLines, "Volume="+v)
	}
	// Podman's journald driver, conmon, names the output for the log tag, else the container (systemd-<unit>).
	containerLines = append(containerLines, "EnvironmentFile="+envPath, "LogOpt=tag="+addonLogIdentifier(m.Slug))

	if len(m.Runtime.Command) > 0 {
		containerLines = append(containerLines, "Entrypoint="+m.Runtime.Command[0])
	}
	if len(combinedExec) > 0 {
		containerLines = append(containerLines, "Exec="+joinQuadletWords(combinedExec))
	}

	if m.Health != nil && len(m.Health.HealthCmd) > 0 {
		if rawCmd, err := json.Marshal(m.Health.HealthCmd); err == nil {
			containerLines = append(containerLines, "HealthCmd="+string(rawCmd))
		}
		if m.Health.IntervalSeconds > 0 {
			containerLines = append(containerLines, fmt.Sprintf("HealthInterval=%ds", m.Health.IntervalSeconds))
		}
		if m.Health.TimeoutSeconds > 0 {
			containerLines = append(containerLines, fmt.Sprintf("HealthTimeout=%ds", m.Health.TimeoutSeconds))
		}
		if m.Health.StartPeriodSeconds > 0 {
			containerLines = append(containerLines, fmt.Sprintf("HealthStartPeriod=%ds", m.Health.StartPeriodSeconds))
		}
	}

	content := header.String() + ini(
		section{"Unit", unitLines},
		section{"Container", containerLines},
		section{"Service", serviceLines},
	)
	r.file(addonContainerPath(m.Slug), "0600", content, sources)
}

// addonRootlessUnit is the service of an add-on without system access: Podman runs as the add-on's user, which
// container root maps to, with no capabilities. Delegate=yes with Podman's cgroupfs manager and --cgroups=split keeps
// Podman, conmon and the container in this unit's cgroup, so no user manager or lingering is needed. The runtime
// directory is fixed: Podman records it on first use. A stop runs podman stop, which gives the container its stop
// timeout before killing it, and signals nothing else in the unit; the container's exit on SIGTERM is 143.
// With ports, it requires its socket units, and andaru addon-sockets puts their descriptors in the order the
// descriptor map numbers them, which systemd does not keep across units, before it runs Podman.
func addonRootlessUnit(m *addon.Manifest, unitLines, serviceLines, volumes []string, envPath string, execArgs []string, stopSec int, sockets []addonSocketUnit) string {
	user := addon.UserName(m.Slug)
	exec := "ExecStart=/usr/bin/podman "
	var socketLines []string
	if len(sockets) > 0 {
		var names, fdNames []string
		for _, u := range sockets {
			names = append(names, u.unitName(m.Slug))
			fdNames = append(fdNames, u.fdName())
		}
		list := strings.Join(names, " ")
		unitLines = append(slices.Clone(unitLines), "Requires="+list, "After="+list)
		// systemd labels a socket unit's sockets for the domain its service's ExecStart= enters: andaru (bin_t) would
		// make them unconfined_service_t's, which SELinux then hides from the container. Podman's own domain keeps
		// them container_runtime_t's, as when Podman is ExecStart=.
		socketLines = []string{"Sockets=" + list, "SELinuxContext=system_u:system_r:container_runtime_t:s0"}
		exec = "ExecStart=/usr/bin/andaru addon-sockets " + strings.Join(fdNames, " ") + " -- /usr/bin/podman "
	}
	argv := []string{"--cgroup-manager=cgroupfs", "run", "--rm", "--replace", "--name", user, "--cgroups=split", "--network=host",
		"--cap-drop=all", "--security-opt=no-new-privileges", "--pull=never", "--log-driver=passthrough", "--sdnotify=conmon"}
	// A grant's group: the service holds it, and crun keeps it (keep-groups) for the container, where it shows as nogroup.
	var groups []string
	if m.JournalAccess != nil || m.PfBlockerNGAccess != nil {
		argv = append(argv, "--group-add=keep-groups")
		volumes = slices.Clone(volumes)
	}
	if m.JournalAccess != nil {
		// systemd-journal's files are 0640 to that group. container_logreader_t is container_t that may also read log files.
		argv = append(argv, "--security-opt=label=type:container_logreader_t")
		// The host's journal and machine ID as they are, read-only and never relabelled (no z or Z); andaru.cil lets
		// container_logreader_t watch the journal's directories and read the volatile journal.
		volumes = append(volumes, "/var/log/journal:/var/log/journal:ro", "/run/log/journal:/run/log/journal:ro",
			"/etc/machine-id:/etc/machine-id:ro")
		groups = append(groups, "systemd-journal")
	}
	if m.PfBlockerNGAccess != nil {
		// The folder and not the socket, which a restarted Core makes anew; never relabelled, as it is Core's: andaru.cil
		// gives it the type a container may use. Core opens the socket to pfb-spoa.
		volumes = append(volumes, addonSPOAHostDir+":"+addonSPOAContDir+":ro", "/usr/lib/pfblockerng/haproxy:"+addonSPOAPagesDir+":ro")
		groups = append(groups, "pfb-spoa")
	}
	var groupLines []string
	if len(groups) > 0 {
		groupLines = []string{"SupplementaryGroups=" + strings.Join(groups, " ")}
	}
	for _, v := range volumes {
		argv = append(argv, "-v", v)
	}
	argv = append(argv, "--env-file="+envPath)
	if len(m.Runtime.Command) > 0 {
		argv = append(argv, "--entrypoint="+m.Runtime.Command[0])
	}
	argv = append(argv, m.Runtime.Image)
	argv = append(argv, execArgs...)
	service := []string{
		// Active once conmon reports the container started, not when Podman forks: an apply verifies on that.
		"Type=notify",
		"NotifyAccess=all",
		"User=" + user,
		"Group=" + user,
		"Delegate=yes",
		runtimeDirectory(m),
		"Environment=XDG_RUNTIME_DIR=" + addon.RuntimeDir(m.Slug),
		exec + joinUnitWords(argv),
		fmt.Sprintf("ExecStop=/usr/bin/podman --cgroup-manager=cgroupfs stop --ignore --time=%d %s", stopSec, user),
	}
	service = slices.Concat(service, groupLines, []string{"KillMode=mixed", "SuccessExitStatus=143"}, socketLines, serviceLines)
	return "# andaru-image: " + m.Runtime.Image + "\n" + ini(section{"Unit", unitLines}, section{"Service", service})
}

// runtimeDirectory is the add-on's runtime directory, and the sockets directory in it when it has sockets.
func runtimeDirectory(m *addon.Manifest) string {
	user := addon.UserName(m.Slug)
	if len(m.Sockets) > 0 {
		return "RuntimeDirectory=" + user + " " + user + "/sockets"
	}
	return "RuntimeDirectory=" + user
}

func bindAddonProperty(prop addon.Property, val any, envMap map[string]string, execArgs *[]string) bool {
	b := prop.Binding
	switch prop.Type {
	case addon.TypeString, addon.TypeZoneReference, addon.TypeReference:
		s, ok := val.(string)
		if !ok {
			return true
		}
		if hasUnsafeDirectiveChar(s) {
			return false
		}
		emitScalarBinding(prop.Name, b, s, envMap, execArgs)
	case addon.TypeBoolean:
		bv, ok := val.(bool)
		if !ok {
			return true
		}
		if b.Type == addon.BindArgument && b.Style == addon.StyleFlag {
			if bv {
				*execArgs = append(*execArgs, b.Name)
			}
			return true
		}
		emitScalarBinding(prop.Name, b, strconv.FormatBool(bv), envMap, execArgs)
	case addon.TypeInteger:
		iv, ok := addon.ToExactInt64(val)
		if !ok {
			return true
		}
		emitScalarBinding(prop.Name, b, strconv.FormatInt(iv, 10), envMap, execArgs)
	case addon.TypeEnum:
		if s, ok := val.(string); ok {
			if hasUnsafeDirectiveChar(s) {
				return false
			}
			emitScalarBinding(prop.Name, b, s, envMap, execArgs)
			return true
		}
		items, ok := addon.ToStringSlice(val)
		if !ok || len(items) == 0 {
			return true
		}
		for _, item := range items {
			if hasUnsafeDirectiveChar(item) {
				return false
			}
		}
		if prop.MaxItems != nil && *prop.MaxItems == 1 && len(items) == 1 {
			emitScalarBinding(prop.Name, b, items[0], envMap, execArgs)
			return true
		}
		emitListBinding(prop.Name, b, items, envMap, execArgs)
	case addon.TypeStringList:
		items, ok := addon.ToStringSlice(val)
		if !ok || len(items) == 0 {
			return true
		}
		for _, item := range items {
			if hasUnsafeDirectiveChar(item) {
				return false
			}
		}
		emitListBinding(prop.Name, b, items, envMap, execArgs)
	}
	return true
}

func emitScalarBinding(propName string, b *addon.Binding, v string, envMap map[string]string, execArgs *[]string) {
	switch b.Type {
	case addon.BindEnvironment:
		envMap[cmp.Or(b.Name, propName)] = v
	case addon.BindArgument:
		*execArgs = append(*execArgs, b.Name, v)
	}
}

func emitListBinding(propName string, b *addon.Binding, items []string, envMap map[string]string, execArgs *[]string) {
	if b.Encoding == nil {
		return
	}
	switch b.Encoding.Mode {
	case addon.EncodeJoin:
		emitScalarBinding(propName, b, strings.Join(items, b.Encoding.Separator), envMap, execArgs)
	case addon.EncodeRepeat:
		if b.Type != addon.BindArgument {
			return
		}
		for _, item := range items {
			emitScalarBinding(propName, b, item, envMap, execArgs)
		}
	}
}

// formatEnvFile renders sorted literal KEY=VALUE lines for Podman --env-file.
// Callers guarantee keys and values contain no NUL bytes or newlines.
func formatEnvFile(envMap map[string]string) string {
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(envMap)) {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(envMap[k])
		b.WriteByte('\n')
	}
	return b.String()
}

// addonLogIdentifier is the journal's SYSLOG_IDENTIFIER of an add-on container's output: its unit's name, never an
// Andaru program's, which the Logs screen's andaru source matches.
func addonLogIdentifier(slug string) string { return "andaru-addon-" + slug }

// joinQuadletWords quotes each argument word for Quadlet Exec= and escapes systemd % specifiers
// and $ variables so ExecStart= passes the literal values to the container.
func joinQuadletWords(words []string) string {
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = quoteOption(strings.NewReplacer("%", "%%", "$", "$$").Replace(w))
	}
	return strings.Join(quoted, " ")
}

// joinUnitWords is joinQuadletWords, quoting only the words that need it, so a unit reads as the command it runs.
func joinUnitWords(words []string) string {
	out := make([]string, len(words))
	for i, w := range words {
		w = strings.NewReplacer("%", "%%", "$", "$$").Replace(w)
		if w == "" || w == ";" || strings.ContainsAny(w, " \t\"'\\") {
			w = quoteOption(w)
		}
		out[i] = w
	}
	return strings.Join(out, " ")
}

func sanitizeUnitLine(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ", "\x00", "").Replace(s)
}
