package pfblockerng

import (
	"cmp"
	"context"
	"maps"
	"math"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
)

// Why a list or a feed failed.
const (
	failedArchive      msg.Key = "pfblockerng.failed.archive"
	failedASNData      msg.Key = "pfblockerng.failed.asnData"
	failedASNDownload  msg.Key = "pfblockerng.failed.asnDownload"
	failedASNStatus    msg.Key = "pfblockerng.failed.asnStatus"
	failedASNToken     msg.Key = "pfblockerng.failed.asnToken"
	failedASNNone      msg.Key = "pfblockerng.failed.asnNoData"
	failedCategories   msg.Key = "pfblockerng.failed.categories"
	failedCategoryNone msg.Key = "pfblockerng.failed.categoryNoData"
	failedCountryData  msg.Key = "pfblockerng.failed.countryData"
	failedCountryEmpty msg.Key = "pfblockerng.failed.countryEmpty"
	failedCountryGone  msg.Key = "pfblockerng.failed.countryDatabase"
	failedCountryKey   msg.Key = "pfblockerng.failed.countryKey"
	failedCountryOld   msg.Key = "pfblockerng.failed.countryOld"
	failedCountryLists msg.Key = "pfblockerng.failed.countryOldLists"
	failedCountryDeny  msg.Key = "pfblockerng.failed.countryOldKey"
	failedCountryToken msg.Key = "pfblockerng.failed.countryOldToken"
	failedCountryAging msg.Key = "pfblockerng.failed.countryOldStatus"
	failedCountryOpen  msg.Key = "pfblockerng.failed.countryLookup"
	failedCountryNone  msg.Key = "pfblockerng.failed.countryNoData"
	failedCountryState msg.Key = "pfblockerng.failed.countryStatus"
	failedCredentials  msg.Key = "pfblockerng.failed.credentials"
	failedDisk         msg.Key = "pfblockerng.failed.diskFull"
	failedBindFamily   msg.Key = "pfblockerng.failed.downloadFromFamily"
	failedDNSLists     msg.Key = "pfblockerng.failed.dnsLists"
	failedDownload     msg.Key = "pfblockerng.failed.download"
	failedEmpty        msg.Key = "pfblockerng.failed.empty"
	failedFiles        msg.Key = "pfblockerng.failed.files"
	failedFileType     msg.Key = "pfblockerng.failed.fileType"
	failedFirewall     msg.Key = "pfblockerng.failed.firewall"
	failedHostPrivate  msg.Key = "pfblockerng.failed.hostPrivate"
	failedHostUnknown  msg.Key = "pfblockerng.failed.hostUnknown"
	failedHTTPStatus   msg.Key = "pfblockerng.failed.httpStatus"
	failedIncomplete   msg.Key = "pfblockerng.failed.incomplete"
	failedLocalFile    msg.Key = "pfblockerng.failed.localFile"
	failedMemory       msg.Key = "pfblockerng.failed.memory"
	failedNames        msg.Key = "pfblockerng.failed.unreadableNames"
	failedNameTaken    msg.Key = "pfblockerng.failed.nameTaken"
	failedNoEntry      msg.Key = "pfblockerng.failed.noEntry"
	failedNoEntryCheck msg.Key = "pfblockerng.failed.noEntryChecked"
	failedOther        msg.Key = "pfblockerng.failed.other"
	failedProxy        msg.Key = "pfblockerng.failed.proxy"
	failedRedirect     msg.Key = "pfblockerng.failed.redirect"
	failedResolve      msg.Key = "pfblockerng.failed.resolve"
	failedRegex        msg.Key = "pfblockerng.failed.tooManyRegex"
	failedRsync        msg.Key = "pfblockerng.failed.rsync"
	failedScript       msg.Key = "pfblockerng.failed.script"
	failedScriptUnused msg.Key = "pfblockerng.failed.scriptUnused"
	failedScriptWanted msg.Key = "pfblockerng.failed.scriptWanted"
	failedSource       msg.Key = "pfblockerng.failed.source"
	failedStopped      msg.Key = "pfblockerng.failed.stopped"
	failedTooLarge     msg.Key = "pfblockerng.failed.tooLarge"
	failedTop1M        msg.Key = "pfblockerng.failed.top1m"
	failedTop1MRefused msg.Key = "pfblockerng.failed.top1mRefused"
	failedTop1MStatus  msg.Key = "pfblockerng.failed.top1mStatus"
	failedUnlocks      msg.Key = "pfblockerng.failed.unlocks"
	failedUnreadable   msg.Key = "pfblockerng.failed.unreadable"
	failedWebPage      msg.Key = "pfblockerng.failed.webPage"
)

// sourceOf stands in a failure's text for the source that the settings have, whose name Failed puts there.
type sourceOf string

const (
	ofCountries sourceOf = "countries"
	ofASNs      sourceOf = "asns"
)

// failures are the texts of Core's codes of an Update's failures, but those that reason fills in. Every other code, which a
// list cannot end with or which is an error in Core, is failedOther.
var failures = func() map[string]*msg.Error {
	out := map[string]*msg.Error{}
	for codes, m := range map[string]*msg.Error{
		"extraction_failed probe_failed unsafe_member_name": msg.New(failedArchive),
		"bind_address_family_missing":                       msg.New(failedBindFamily),
		"credential_missing":                                msg.New(failedCredentials),
		"feed_fetch_failed feed_probe_failed":               msg.New(failedDownload),
		"staging_space_low":                                 msg.New(failedDisk),
		"below_min_content":                                 msg.New(failedEmpty),
		"mime_not_allowed inner_mime_not_allowed compressed_mime_not_allowed": msg.New(failedFileType),
		"nul_bytes nul_in_every_line":                                         msg.New(failedFileType),
		"set_not_applied":                                                     msg.New(failedFirewall),
		"feed_host_refused":                                                   msg.New(failedHostPrivate),
		"feed_host_unresolved":                                                msg.New(failedHostUnknown),
		"curl_incomplete":                                                     msg.New(failedIncomplete),
		"local_feed_failed":                                                   msg.New(failedLocalFile),
		"set_id_taken set_unpublishable":                                      msg.New(failedNameTaken),
		"proxy_unusable":                                                      msg.New(failedProxy),
		"feed_redirect_refused":                                               msg.New(failedRedirect),
		"names_unanswered whois_partial":                                      msg.New(failedResolve),
		"category_not_in_data":                                                msg.New(failedCategoryNone),
		"country_not_in_data":                                                 msg.New(failedCountryNone).With(map[string]any{"source": ofCountries}),
		"asn_not_in_data":                                                     msg.New(failedASNNone),
		"asn_data_missing":                                                    msg.New(failedASNData).With(map[string]any{"source": ofASNs}),
		"rsync_failed rsync_unavailable":                                      msg.New(failedRsync),
		"script_failed":                                                       msg.New(failedScript),
		"list_script_refused":                                                 msg.New(failedScriptUnused),
		"feed_source_invalid":                                                 msg.New(failedSource),
		"cancelled":                                                           msg.New(failedStopped),
		"download_too_large local_too_large rsync_too_large xlsx_too_many_addresses": msg.New(failedTooLarge),
		"ip_parse_failed":       msg.New(failedUnreadable),
		"dnsbl_parse_failed":    msg.New(failedFiles), // what cannot be read in a list of domains ends it with no_usable_entry
		"dnsbl_snapshot_failed": msg.New(failedDNSLists),
		"feed_waits_for_ram":    msg.New(failedMemory),
		"regex_cap_exceeded":    msg.New(failedRegex),
		"ip_unlocks_unreadable": msg.New(failedUnlocks),
		"html_error_page":       msg.New(failedWebPage),
		"baseline_commit_failed baseline_unavailable custom_source_unavailable":                                      msg.New(failedFiles),
		"feed_directory_invalid feed_directory_missing feed_directory_unavailable feed_folder_unrecoverable":         msg.New(failedFiles),
		"feed_force_prepare_failed feed_lists_not_kept normalized_feed_unavailable parsed_publish_failed":            msg.New(failedFiles),
		"run_folder_failed run_folder_unrecoverable":                                                                 msg.New(failedFiles),
		"script_directory_invalid set_not_read validators_retire_failed reputation_not_recorded et_reprocess_failed": msg.New(failedFiles),
	} {
		for _, code := range strings.Fields(codes) {
			out[code] = m
		}
	}
	return out
}()

// noFailure are the codes of a list that was made and is in force: some of its rows are left out, or are slow.
var noFailure = []string{"member_refused", "rows_left_out", "regex_feed_heavy", "safesearch_row_refused"}

// Failure is what Core's Updates left failed. Its reason holds none of Core's words, nor of a server's.
type Failure struct {
	resource string
	since    int64
	reason   *msg.Error
}

// Failures are what the Updates so far left failed, and country data that is old, which comes with time.
func (c Client) Failures(ctx context.Context) ([]Failure, error) {
	var answer struct {
		Failures []struct {
			Resource, Code string
			Params         map[string]any
			Since          int64
		}
	}
	if err := c.call(ctx, "GetUpdateFailures", nil, &answer); err != nil {
		return nil, err
	}
	var out []Failure
	for _, f := range answer.Failures {
		if !slices.Contains(noFailure, f.Code) {
			out = append(out, Failure{f.Resource, f.Since, reason(f.Resource, f.Code, f.Since, f.Params)})
		}
	}
	return out, nil
}

// reason is the text of a failure's code. Of params it takes only what the text names, by its type: one that does not read
// gives the code's text without it. The data of countries and of AS numbers has texts of
// its own, as it is no feed's.
func reason(resource, code string, since int64, params map[string]any) *msg.Error {
	// number is a whole number of params from 0 below a billion; absent says that params has none by that name.
	number := func(name string) (n int, ok, absent bool) {
		f, ok := params[name].(float64)
		_, there := params[name]
		return int(f), ok && f >= 0 && f < 1e9 && f == math.Trunc(f), !there
	}
	status, answered, _ := number("status")
	answered = answered && status >= 100 && status <= 999
	refused := answered && (status == 401 || status == 403) // a source's answer to a wrong key or token
	named, _ := params["provider"].(string)
	provider := Source(named)
	switch code {
	case "country_data_old":
		// Its reason is the code of the failure that keeps it old, with that one's params.
		why, _ := params["reason"].(string)
		date := time.Unix(since, 0).UTC().Format(time.DateOnly)
		// Core names every source but MaxMind.
		source := cmp.Or(sourceNames[provider], sourceNames[SourceMaxMind])
		switch {
		case why == "token_missing":
			return msg.New(failedCountryToken).With(map[string]any{"date": date, "source": source})
		case why == "country_conversion_failed":
			return msg.New(failedCountryLists).With(map[string]any{"date": date})
		case why != "http_status" || !answered:
			return msg.New(failedCountryOld).With(map[string]any{"date": date})
		case refused:
			return msg.New(failedCountryDeny).With(map[string]any{"date": date, "source": source})
		default:
			return msg.New(failedCountryAging).With(map[string]any{"date": date, "status": status, "source": source})
		}
	case "country_database_missing":
		return msg.New(failedCountryGone).With(map[string]any{"source": ofCountries})
	case "country_set_empty": // of the source that the lists were made of, which the settings may have left since
		if name, ok := sourceNames[provider]; ok {
			return msg.New(failedCountryEmpty).With(map[string]any{"source": name})
		}
	case "country_lookup_failed": // the database is there and cannot be opened
		return msg.New(failedCountryOpen)
	}
	if file, ok := strings.CutPrefix(resource, "extra/geoip/"); ok || resource == "geoip" {
		// The file says whose it is: until the next Update the settings may have another source than the one that failed.
		source := sourceNames[SourceMaxMind]
		switch file {
		case "ipinfo_lite.mmdb":
			source = sourceNames[SourceIPinfo]
		case "ip2location_lite.mmdb":
			source = sourceNames[SourceIP2Location]
		}
		switch {
		case code != "http_status" || !answered:
			return msg.New(failedCountryData)
		case refused:
			return msg.New(failedCountryKey).With(map[string]any{"source": source})
		default:
			return msg.New(failedCountryState).With(map[string]any{"status": status, "source": source})
		}
	}
	if strings.HasPrefix(resource, "extra/asn/") { // the file is the same for each source, so the texts name none
		switch {
		case code != "http_status" || !answered:
			return msg.New(failedASNDownload)
		case refused:
			return msg.New(failedASNToken)
		default:
			return msg.New(failedASNStatus).With(map[string]any{"status": status})
		}
	}
	if strings.HasPrefix(resource, categoriesDownload) {
		return msg.New(failedCategories)
	}
	if resource == top1mDownload || resource == top1mList {
		switch {
		case code == "http_status" && refused: // Cloudflare's answer to a wrong token
			return msg.New(failedTop1MRefused).With(map[string]any{"status": status})
		case code == "http_status" && answered:
			return msg.New(failedTop1MStatus).With(map[string]any{"status": status})
		}
		return msg.New(failedTop1M)
	}
	switch code {
	case "http_status":
		if answered {
			return msg.New(failedHTTPStatus).With(map[string]any{"status": status})
		}
		return msg.New(failedDownload)
	case "converter_script_needed":
		kind, _ := params["kind"].(string)
		if slices.Contains([]string{"csv", "html", "xml", "json"}, kind) {
			return msg.New(failedScriptWanted).With(map[string]any{"kind": strings.ToUpper(kind)})
		}
	case "no_usable_entry":
		lines, ok, _ := number("lines")
		skipped, read, absent := number("skipped")
		switch {
		case !ok || lines == 0 || !read && !absent || skipped > lines:
			if strings.HasPrefix(resource, "feed/"+familyDNS+":") {
				return msg.New(failedNames)
			}
			return msg.New(failedUnreadable)
		case skipped > 0:
			return msg.New(failedNoEntryCheck).With(map[string]any{"count": lines, "skipped": skipped})
		}
		return msg.New(failedNoEntry).With(map[string]any{"count": lines})
	}
	if m := failures[code]; m != nil {
		return m
	}
	return msg.New(failedOther)
}

// Core's work for TOP1M: its download, and the names that it takes from that; and for the category blacklists, by provider.
const (
	categoriesDownload = "extra/blacklist/"
	top1mDownload      = "extra/top1m"
	top1mList          = "dnsbl/top1m"
)

// StatusFamilyDNS stands for the family of what the DNS lists have.
const StatusFamilyDNS = "dns"

// The kinds of what failed.
const (
	FailedList     = "list"
	FailedCombined = "combined" // all lists of a class together
	FailedFeed     = "feed"
	FailedCountry  = "country"
	FailedASN      = "asn"
	FailedCategory = "category"
	FailedShared   = "shared" // data that the lists share
)

// ListFailure is a failure in Andaru's names.
type ListFailure struct {
	Kind string
	// ID and Name are the list's or the feed's. Of a combined list, Name is the class. Family is ipv4, ipv6 or StatusFamilyDNS, and
	// "" for data that all lists share.
	ID, Name, Family string
	// Refs are the codes of the countries, the AS numbers or the categories as an entry has them, of any list of the family that failed for this reason.
	Refs   []string
	Since  int64
	Reason *msg.Error
}

// Failed are the failures of what is on, in the lists' names.
func (s *Settings) Failed(failures []Failure) []ListFailure {
	lists := map[string]ListFailure{}
	for _, l := range s.IPLists {
		if !l.Enabled {
			continue
		}
		if l.HasSet() { // one that is Exempt now may have had a set
			lists["ip-set/"+l.Name+"/"+l.Family] = ListFailure{Kind: FailedList, ID: l.ID, Name: l.Name, Family: l.Family}
		}
		for _, e := range l.Entries {
			switch i := slices.IndexFunc(s.IPFeeds, func(f Feed) bool { return f.ID == e.Ref }); {
			case !e.Enabled:
			case e.Kind != "feed":
				lists["feed/"+l.Family+":"+e.Kind+"-"+e.Ref] = ListFailure{Kind: e.Kind, Family: l.Family, Refs: []string{e.Ref}}
			case i >= 0:
				f := &s.IPFeeds[i]
				lists["feed/"+f.CoreID()] = ListFailure{Kind: FailedFeed, ID: f.ID, Name: f.Name, Family: f.Family}
			}
		}
	}
	for _, class := range s.IPSettings.Combined {
		for _, family := range []string{"ipv4", "ipv6"} {
			lists["ip-aggregate/"+class+"/"+family] = ListFailure{Kind: FailedCombined, Name: class, Family: family}
		}
	}
	categories := s.categories()
	for _, ref := range categories {
		provider, name, _ := strings.Cut(ref, "/")
		lists["feed/"+familyDNS+":category-"+provider+"-"+name] = ListFailure{Kind: FailedCategory, Family: StatusFamilyDNS, Refs: []string{ref}}
	}
	for _, l := range s.DNSLists {
		if !l.Enabled {
			continue
		}
		for _, e := range l.Entries {
			if i := slices.IndexFunc(s.DNSFeeds, func(f Feed) bool { return f.ID == e.Ref }); e.Enabled && i >= 0 {
				f := &s.DNSFeeds[i]
				lists["feed/"+f.CoreID()] = ListFailure{Kind: FailedFeed, ID: f.ID, Name: f.Name, Family: StatusFamilyDNS}
			}
		}
	}
	var out []ListFailure
	for _, f := range failures {
		archive := strings.HasPrefix(f.resource, categoriesDownload)
		names := strings.HasPrefix(f.resource, "dnsbl/") || f.resource == top1mDownload || archive
		top1m := f.resource == top1mDownload || f.resource == top1mList
		if names && !s.blocksNames() || top1m && !s.top1M() || archive && len(categories) == 0 {
			continue // of what was on before
		}
		if f.resource == top1mList && slices.ContainsFunc(failures, func(o Failure) bool { return o.resource == top1mDownload }) {
			continue // it only follows from the download
		}
		of, ok := lists[f.resource]
		if kind, _, _ := strings.Cut(f.resource, "/"); !ok && f.resource != "ip-set/feeds" && slices.Contains([]string{"feed", "ip-aggregate", "ip-set"}, kind) {
			continue // of a list, a feed or a class that is off or gone, which the next Update sees
		}
		if !ok {
			of.Kind = FailedShared
			if names {
				of.Family = StatusFamilyDNS
			}
		}
		f.reason = s.IPSettings.named(f.reason)
		// All countries mostly fail together, as do the files of the country data: once is enough.
		if len(of.Refs) > 0 || of.Kind == FailedShared {
			if i := slices.IndexFunc(out, func(o ListFailure) bool {
				return o.Kind == of.Kind && o.Family == of.Family && reflect.DeepEqual(o.Reason, f.reason)
			}); i >= 0 {
				out[i].Refs, out[i].Since = append(out[i].Refs, of.Refs...), min(out[i].Since, f.since)
				continue
			}
		}
		of.Since, of.Reason = f.since, f.reason
		out = append(out, of)
	}
	for i := range out {
		if key := out[i].Reason.Key; key == failedCountryNone || key == failedASNNone || key == failedCategoryNone {
			out[i].Reason = with(out[i].Reason, "count", len(out[i].Refs))
		}
	}
	return out
}

// named is m with the name of the source that it is about.
func (s *IPSettings) named(m *msg.Error) *msg.Error {
	switch m.Params["source"] {
	case ofCountries:
		return with(m, "source", sourceNames[s.countries()])
	case ofASNs:
		return with(m, "source", sourceNames[s.asns()])
	}
	return m
}

// with is m with one parameter more, or another value of it.
func with(m *msg.Error, name string, value any) *msg.Error {
	params := map[string]any{}
	maps.Copy(params, m.Params)
	params[name] = value
	return m.With(params)
}
