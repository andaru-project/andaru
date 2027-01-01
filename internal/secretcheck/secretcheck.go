// Package secretcheck holds the places a secret's value leaves its type to an allowlist: where a secret is revealed,
// where its value becomes something else (a string, bytes, another type), and where one is built from a plain string.
// It also refuses keeping a SecretValue in an unexported struct field or as a map key, where fmt and json read the
// string past its methods, handing reflect a value of a type that holds one (reflect.ValueOf(v).String() reads it,
// SetString builds it), and fmt scanning into one (fmt.Sscan(s, &v) builds it). Every place a secret becomes a plain
// string is then on one reviewed list, allowed below.
// TestModule runs it over the module's code (not its tests, which build and read secrets freely).
//
// It does not see a value that reaches a plain string or the output without any of these: %p, whose bad-verb text fmt
// prints past Format; a value boxed in an interface implicitly and kept in an unexported field, or so handed to
// reflect or a fmt scan (reflect.ValueOf(x) where x is an any holding one, or fmt.Sscan through a function value);
// unsafe; a constant given the type implicitly (var v secret.SecretValue = "x"); and generic code
// written around the type (a Reveal through an interface type parameter, a map or field typed by a type parameter
// instantiated with SecretValue, a SecretValue built through a ~string type parameter): of generics it sees only a
// SecretValue passed as a ~string type argument. Those are evasions, which review catches, not the slips it is for.
package secretcheck

import (
	"go/ast"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/types/typeutil"
)

const (
	secretPkg = "github.com/andaru-project/andaru/internal/secret"
	module    = "github.com/andaru-project/andaru/"
)

// The operations held to the allowlist.
const (
	opReveal  = "Secret.Reveal"                                     // loads a value from a store
	opConvert = "conversion of a SecretValue"                       // makes the value a plain string, bytes or another type
	opBuild   = "building a SecretValue from a plain string"        // SecretValue(s)
	opKeep    = "a SecretValue in an unexported field or a map key" // where fmt and json read the string past its methods
	opReflect = "reflection on a SecretValue"                       // reflect reads and sets the string past its methods
)

// ddnsSenders are where the dynamic DNS sender's providers take their credentials into the requests they send, and
// where Run takes them to redact its answers. The API providers hand theirs to internal/dnsapi as they are.
var ddnsSenders = []string{
	"internal/ddns.duckdns.Update", "internal/ddns.customSend", "internal/ddns.rfc2136Send", "internal/ddns.secretForms",
}

// notificationSenders are where andaru-outbound's senders take a channel's credentials into the requests they send.
var notificationSenders = []string{
	"internal/outbound.sendWebhook", "internal/outbound.sendNtfy", "internal/outbound.sendPushover",
	"internal/outbound.sendTelegram", "internal/outbound.sendEmail",
}

// acmeSenders are where andaru-outbound's ACME issuer takes an order's credentials into what it sends: the EAB key it
// binds the account with, and the DNS providers' credentials dnsapi does not take.
var acmeSenders = []string{"internal/acme.decodeEAB", "internal/acme.acmeDNS", "internal/acme.webhook"}

// pkiReaders are where internal/pki reads a key's PEM: to parse a private key, to tell a tls-crypt key's kind, to trim
// a pasted one, and to wrap a client key with its server's.
var pkiReaders = []string{"internal/pki.ParseKey", "internal/pki.TLSCryptKeyKind", "internal/pki.TLSCryptKeyBlock", "internal/pki.TLSCryptV2ClientKey"}

// pkiMakers are where internal/pki makes a key's PEM: a private key it generated or imported, a tls-crypt-v2 server or
// client key, and a pasted tls-crypt key trimmed to its block.
var pkiMakers = []string{"internal/pki.EncodeKey", "internal/pki.TLSCryptV2ServerKey", "internal/pki.TLSCryptV2ClientKey", "internal/pki.TLSCryptKeyBlock"}

// renderWriters are where render puts a secret into the content of a file it writes: certificate and tls-crypt keys,
// WireGuard keys, IPsec and PPPoE secrets (whose length and characters pppoe checks first), OpenVPN passwords, and the
// digest of the metrics password; pfblockerng.values puts the feeds' credentials into the settings file of pfBlockerNG's Core.
var renderWriters = []string{
	"internal/render.renderer.secret", "internal/render.renderer.secretFile", "internal/render.renderer.ipsecCertificate",
	"internal/render.keyedCertificateFiles", "internal/render.listCertificateFiles", "internal/render.pskLine",
	"internal/render.authFile", "internal/render.pppoePasswordWord", "internal/render.passwordDigest",
	"internal/render.renderer.dnsCertificate",
	"internal/pfblockerng.values",
}

// signIns are where a sign-in through the OpenID Connect provider hands its secrets to what checks or sends them: the
// authorization request, the code's redemption, the comparisons with what came back, and the browser's cookie. A logout
// token goes to the library that checks it.
var signIns = []string{
	"internal/oidc.Client.Begin", "internal/oidc.Client.Redeem", "internal/oidc.Client.Take", "internal/oidc.Client.verify",
	"internal/oidc.Client.VerifyLogout",
	"internal/engine.webAPI.startProviderSignIn",
}

// allowed lists, for each operation, where it may happen: a package (its path below the module), or a function in
// one ("internal/x.Func", "internal/x.Type.Method"; "internal/x.Type" allows its methods). A function literal belongs
// to the function it is written in. internal/secret itself is free of the check.
var allowed = map[string][]string{
	opReveal: {
		"internal/config.outboundSecretsOf",  // the secret store, reading what andaru-outbound may send
		"internal/config.Store.SecretValues", // the secret store, reading what no notification may carry
		"internal/outbound.Service.secrets",  // andaru-outbound, reading the secrets file
		"internal/outbound.learn",            // andaru-outbound, scrubbing its logs of the secrets file's values
		"internal/config.coreValue",          // the secret store, reading a core secret for render and the PKI
	},
	opConvert: slices.Concat([]string{
		"internal/engine.secretsFile.replace",       // writes the secrets file andaru-outbound reads
		"internal/gitsync.Key.MarshalJSON",          // the deploy key, into a settings repository job
		"internal/netplane/proxy.credentials.plain", // a target's credentials, for the service's drivers and the job that takes them there
		"internal/outbound.Service.remoteGit",       // writes the deploy key for ssh, for one run
		"internal/dnsapi.Bearer",                    // a DNS provider's Authorization header
		"internal/dnsapi.PorkbunKeys",               // Porkbun's keys, in its requests' bodies
		"internal/redact.forms",                     // the forms the outputs scrub
		"internal/engine.keyWrite",                  // a PKI key, into the secret write that stores it
		"internal/config.acmeCertificateChanges",    // an issued certificate's key, into the secret write that stores it
		"internal/engine.identityAPI.createToken",   // the account's password, into the check of it
		"internal/config.NetplaneDevice.write",      // a device's credentials, into the secret writes that store them
		"internal/config.restoreNetplane",           // a restored device's credentials, into the secret document
		"internal/netplane/devices.Encode",          // devices' credentials, into the document of a backup or settings repository
		"cmd/netplane.configurationOf",              // a restored device's credentials, into its file of environment variables
		"internal/engine.targetConfig",              // a device's credentials, for its Netplane driver
		"internal/engine.inlineKey",                 // a client's private and tls-crypt keys, into the profile it downloads
	}, ddnsSenders, notificationSenders, acmeSenders, pkiReaders, renderWriters, signIns),
	opBuild: slices.Concat([]string{
		"internal/engine.syncCoordinator.remote",      // the deploy key, read from the sync state directory
		"internal/gitsync.Key.UnmarshalJSON",          // the deploy key, out of a settings repository job
		"internal/generation.learn",                   // the add-on secrets a script may log back, for the helpers' logs to scrub
		"internal/engine.requestSecret.UnmarshalJSON", // a private or tls-crypt key a PKI request carries, or the password of a token request
		"internal/oidc.random",                        // the random values of a sign-in through the provider
		"internal/engine.webAPI.endProviderSessions",  // the logout token a request of the provider carries
		"internal/engine.ovpnProfile.readKeys",        // the client's private and tls-crypt keys, out of an imported profile
		"internal/netplane/devices.Decode",            // devices' credentials, out of the document of a backup or settings repository
		"cmd/netplane.runBackup",                      // a target's credentials, for the backup
		"internal/netplane/proxy.typed",               // a target's credentials, for a job of andaru-netplane's and out of it
		"internal/netplane/poller.credentials",        // a target's credentials, to scrub from what it answers a poll or diagnostic
	}, pkiMakers),
	opKeep:    {},
	opReflect: {},
}

// Analyzer reports each operation outside its allowlist.
var Analyzer = &analysis.Analyzer{
	Name: "secretcheck",
	Doc:  "holds revealing a secret, converting its value and building one from a plain string to an allowlist, and refuses keeping the value in an unexported field or map key and reflection on it",
	Run:  run,
}

func run(pass *analysis.Pass) (any, error) {
	if pass.Pkg.Path() == secretPkg {
		return nil, nil
	}
	pkg := strings.TrimPrefix(pass.Pkg.Path(), module)
	for _, file := range pass.Files {
		for _, decl := range file.Decls {
			where := pkg
			if fn, ok := decl.(*ast.FuncDecl); ok {
				where += "." + fn.Name.Name // a blank function has no object
				if obj, ok := pass.TypesInfo.Defs[fn.Name].(*types.Func); ok {
					where = pkg + "." + funcName(obj)
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				if op := operation(pass.TypesInfo, n); op != "" && !allows(op, where) {
					pass.Reportf(n.Pos(), "%s in %s, which internal/secretcheck does not allow", op, where)
				}
				return true
			})
		}
	}
	return nil, nil
}

// operation is the operation n is, or "".
func operation(info *types.Info, n ast.Node) string {
	switch n := n.(type) {
	case *ast.SelectorExpr: // a call, a method value or a method expression
		fn, ok := info.Uses[n.Sel].(*types.Func)
		if !ok {
			return ""
		}
		if inSecret(fn) && funcName(fn) == "Secret.Reveal" {
			return opReveal
		}
		// Reveal through an interface Secret satisfies.
		if recv := fn.Signature().Recv(); recv != nil && types.IsInterface(recv.Type()) && fn.Name() == "Reveal" {
			for v := range fn.Signature().Results().Variables() {
				if isValue(v.Type()) {
					return opReveal
				}
			}
		}
	case *ast.Ident: // a generic instantiated with the value for a type parameter that may convert it, such as ~string
		inst, ok := info.Instances[n]
		if !ok {
			return ""
		}
		var params *types.TypeParamList
		switch o := info.Uses[n].(type) {
		case *types.Func:
			params = o.Origin().Signature().TypeParams()
		case *types.TypeName:
			if named, ok := o.Type().(*types.Named); ok {
				params = named.Origin().TypeParams()
			}
		}
		for i, t := range slices.Collect(inst.TypeArgs.Types()) {
			if inPkg(info.Uses[n], "reflect") && keeps(t) { // reflect.TypeFor[secret.SecretValue]
				return opReflect
			}
			if isValue(t) && params != nil && i < params.Len() && types.ConvertibleTo(params.At(i), types.Typ[types.String]) {
				return opConvert
			}
		}
	case *ast.StructType: // fmt reads an unexported field by reflection; it calls an exported one's methods
		for _, f := range n.Fields.List {
			unexported := slices.ContainsFunc(f.Names, func(n *ast.Ident) bool { return !n.IsExported() })
			if len(f.Names) == 0 { // embedded: the field is named after its type
				unexported = !ast.IsExported(embeddedName(f.Type))
			}
			if unexported && keeps(info.TypeOf(f.Type)) {
				return opKeep
			}
		}
	case *ast.MapType:
		if isValue(info.TypeOf(n.Key)) {
			return opKeep
		}
	case *ast.IndexExpr: // a byte of the value
		if isValue(info.TypeOf(n.X)) {
			return opConvert
		}
	case *ast.RangeStmt: // its bytes or runes
		if isValue(info.TypeOf(n.X)) {
			return opConvert
		}
	case *ast.CallExpr:
		if b, ok := info.Uses[identOf(n.Fun)].(*types.Builtin); ok {
			switch b.Name() {
			case "copy", "append": // copy(dst, v) and append(dst, v...) take its bytes
				if (b.Name() == "copy" || n.Ellipsis.IsValid()) && isValue(info.TypeOf(n.Args[len(n.Args)-1])) {
					return opConvert
				}
			case "print", "println": // write its bytes, past its methods
				if slices.ContainsFunc(n.Args, func(a ast.Expr) bool { return isValue(info.TypeOf(a)) }) {
					return opConvert
				}
			}
			return ""
		}
		if fn, ok := typeutil.Callee(info, n).(*types.Func); ok {
			switch {
			case inPkg(fn, "reflect"): // reflect.ValueOf(v), reflect.TypeOf(v), and the like
				if slices.ContainsFunc(argTypes(info, n.Args), keeps) {
					return opReflect
				}
			case inPkg(fn, "fmt") && strings.Contains(strings.ToLower(fn.Name()), "scan"): // Scan, Sscanf, Fscanln, ...
				for _, t := range argTypes(info, n.Args) {
					if p, ok := types.Unalias(t).(*types.Pointer); ok && keeps(p.Elem()) {
						return opBuild
					}
				}
			}
		}
		if len(n.Args) != 1 || !info.Types[n.Fun].IsType() {
			return ""
		}
		to, from := valueOrPointer(info.TypeOf(n.Fun)), valueOrPointer(info.TypeOf(n.Args[0]))
		switch {
		case from && !to:
			return opConvert
		case to && (!from || info.Types[n.Args[0]].Value != nil): // a constant takes the type it converts to
			return opBuild
		}
	}
	return ""
}

// embeddedName is the name an embedded field takes: its type's, without a pointer, package or type arguments.
func embeddedName(e ast.Expr) string {
	for {
		switch x := e.(type) {
		case *ast.StarExpr:
			e = x.X
		case *ast.SelectorExpr:
			return x.Sel.Name
		case *ast.IndexExpr:
			e = x.X
		case *ast.IndexListExpr:
			e = x.X
		case *ast.Ident:
			return x.Name
		default:
			return ""
		}
	}
}

// keeps reports whether t holds the value: is it, or (deep, through defined types too) has it in an element or a
// struct's field, which fmt reads by reflection below an unexported field.
func keeps(t types.Type) bool {
	seen := map[types.Type]bool{}
	var holds func(t types.Type) bool
	holds = func(t types.Type) bool {
		if isValue(t) {
			return true
		}
		if seen[t] {
			return false
		}
		seen[t] = true
		switch u := t.Underlying().(type) {
		case *types.Map:
			return holds(u.Key()) || holds(u.Elem())
		case interface{ Elem() types.Type }: // slice, array, chan, pointer
			return holds(u.Elem())
		case *types.Struct:
			for f := range u.Fields() {
				if holds(f.Type()) {
					return true
				}
			}
		}
		return false
	}
	return holds(t)
}

func identOf(e ast.Expr) *ast.Ident {
	id, _ := ast.Unparen(e).(*ast.Ident)
	return id
}

// argTypes are the types of a call's arguments, a multi-value call's results one by one (f(g()) passes each).
func argTypes(info *types.Info, args []ast.Expr) []types.Type {
	var ts []types.Type
	for _, a := range args {
		if tuple, ok := info.TypeOf(a).(*types.Tuple); ok {
			for v := range tuple.Variables() {
				ts = append(ts, v.Type())
			}
			continue
		}
		ts = append(ts, info.TypeOf(a))
	}
	return ts
}

func inSecret(o types.Object) bool { return inPkg(o, secretPkg) }

func inPkg(o types.Object, path string) bool {
	return o != nil && o.Pkg() != nil && o.Pkg().Path() == path
}

// valueOrPointer reports whether t is the value or a pointer to it, which converts to a *string as the value does to
// a string.
func valueOrPointer(t types.Type) bool {
	if p, ok := types.Unalias(t).(*types.Pointer); ok {
		t = p.Elem()
	}
	return isValue(t)
}

// isValue reports whether t is secret.SecretValue.
func isValue(t types.Type) bool {
	named, ok := types.Unalias(t).(*types.Named)
	return ok && inSecret(named.Obj()) && named.Obj().Name() == "SecretValue"
}

// funcName is fn's name, Type.Method for a method.
func funcName(fn *types.Func) string {
	recv := fn.Signature().Recv()
	if recv == nil {
		return fn.Name()
	}
	t := recv.Type()
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	if named, ok := types.Unalias(t).(*types.Named); ok {
		return named.Obj().Name() + "." + fn.Name()
	}
	return fn.Name()
}

// allows reports whether where, a package or a function in one, may do op.
func allows(op, where string) bool {
	return slices.ContainsFunc(allowed[op], func(a string) bool { return where == a || strings.HasPrefix(where, a+".") })
}
