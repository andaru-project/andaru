package pfblockerng

import (
	"context"
	"math"
	"reflect"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
)

// Why a list or a feed failed.
const (
	failedArchive      msg.Key = "pfblockerng.failed.archive"
	failedCountryData  msg.Key = "pfblockerng.failed.countryData"
	failedCountryKey   msg.Key = "pfblockerng.failed.countryKey"
	failedCountryOpen  msg.Key = "pfblockerng.failed.countryLookup"
	failedCountryNone  msg.Key = "pfblockerng.failed.countryNoData"
	failedCountryState msg.Key = "pfblockerng.failed.countryStatus"
	failedCredentials  msg.Key = "pfblockerng.failed.credentials"
	failedDisk         msg.Key = "pfblockerng.failed.diskFull"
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
	failedNameTaken    msg.Key = "pfblockerng.failed.nameTaken"
	failedNoEntry      msg.Key = "pfblockerng.failed.noEntry"
	failedNoEntryCheck msg.Key = "pfblockerng.failed.noEntryChecked"
	failedOther        msg.Key = "pfblockerng.failed.other"
	failedProxy        msg.Key = "pfblockerng.failed.proxy"
	failedRedirect     msg.Key = "pfblockerng.failed.redirect"
	failedResolveAll   msg.Key = "pfblockerng.failed.resolveAll"
	failedResolveSome  msg.Key = "pfblockerng.failed.resolveSome"
	failedRsync        msg.Key = "pfblockerng.failed.rsync"
	failedScript       msg.Key = "pfblockerng.failed.script"
	failedScriptUnused msg.Key = "pfblockerng.failed.scriptUnused"
	failedScriptWanted msg.Key = "pfblockerng.failed.scriptWanted"
	failedSource       msg.Key = "pfblockerng.failed.source"
	failedStopped      msg.Key = "pfblockerng.failed.stopped"
	failedTooLarge     msg.Key = "pfblockerng.failed.tooLarge"
	failedUnreadable   msg.Key = "pfblockerng.failed.unreadable"
	failedWebPage      msg.Key = "pfblockerng.failed.webPage"
)

// failures are the texts of Core's codes of an Update's failures, but those that reason fills in. Every other code, which an
// IP list cannot end with or which is an error in Core, is failedOther.
var failures = func() map[string]*msg.Error {
	out := map[string]*msg.Error{}
	for codes, m := range map[string]*msg.Error{
		"extraction_failed probe_failed unsafe_member_name": msg.New(failedArchive),
		"credential_missing":                              msg.New(failedCredentials),
		"feed_failed feed_fetch_failed feed_probe_failed": msg.New(failedDownload),
		"staging_space_low":                               msg.New(failedDisk),
		"below_min_content":                               msg.New(failedEmpty),
		"mime_not_allowed inner_mime_not_allowed compressed_mime_not_allowed": msg.New(failedFileType),
		"nul_bytes nul_in_every_line":                                         msg.New(failedFileType),
		"set_not_applied":                                                     msg.New(failedFirewall),
		"feed_host_refused":                                                   msg.New(failedHostPrivate),
		"feed_host_unresolved":                                                msg.New(failedHostUnknown),
		"curl_incomplete":                                                     msg.New(failedIncomplete),
		"local_feed_failed":                                                   msg.New(failedLocalFile),
		"list_name_taken set_id_taken set_unpublishable":                      msg.New(failedNameTaken),
		"proxy_unusable":                                                      msg.New(failedProxy),
		"feed_redirect_refused":                                               msg.New(failedRedirect),
		"whois_failed":                                                        msg.New(failedResolveAll),
		"whois_partial":                                                       msg.New(failedResolveSome),
		"rsync_failed rsync_unavailable":                                      msg.New(failedRsync),
		"script_failed":                                                       msg.New(failedScript),
		"list_script_refused":                                                 msg.New(failedScriptUnused),
		"feed_source_invalid":                                                 msg.New(failedSource),
		"cancelled":                                                           msg.New(failedStopped),
		"download_too_large local_too_large rsync_too_large xlsx_too_many_addresses": msg.New(failedTooLarge),
		"ip_parse_failed": msg.New(failedUnreadable),
		"html_error_page": msg.New(failedWebPage),
		"baseline_commit_failed baseline_unavailable custom_source_unavailable fail_marker_publish_failed fail_marker_remove_failed": msg.New(failedFiles),
		"feed_directory_invalid feed_directory_missing feed_directory_unavailable feed_folder_unrecoverable":                         msg.New(failedFiles),
		"feed_force_prepare_failed feed_lists_not_kept normalized_feed_unavailable parsed_publish_failed":                            msg.New(failedFiles),
		"probe_record_remove_failed probe_source_write_failed probe_unavailable run_folder_failed run_folder_unrecoverable":          msg.New(failedFiles),
		"script_directory_invalid set_not_read validators_retire_failed reputation_not_recorded et_reprocess_failed":                 msg.New(failedFiles),
	} {
		for _, code := range strings.Fields(codes) {
			out[code] = m
		}
	}
	return out
}()

// noFailure are the codes of a list that was made and is in force: some of its rows are no address, or are slow.
var noFailure = []string{"member_refused", "rows_left_out", "regex_feed_heavy"}

// Failure is what Core's Updates left failed. Its reason holds none of Core's words, nor of a server's.
type Failure struct {
	resource, code, stage string
	since                 int64
	reason                *msg.Error
}

// Failures are what the Updates so far left failed: only an Update changes them.
func (c Client) Failures(ctx context.Context) ([]Failure, error) {
	var answer struct {
		Failures []struct {
			Resource, Code, Stage string
			Params                map[string]any
			Since                 int64
		}
	}
	if err := c.call(ctx, "GetUpdateFailures", nil, &answer); err != nil {
		return nil, err
	}
	var out []Failure
	for _, f := range answer.Failures {
		if !slices.Contains(noFailure, f.Code) {
			out = append(out, Failure{f.Resource, f.Code, f.Stage, f.Since, reason(f.Resource, f.Code, f.Params)})
		}
	}
	return out, nil
}

// reason is the text of a failure's code. Of params it takes only what the text names, by its type: one that does not read
// gives the code's text without it. The country data has texts of its own: it is MaxMind's, and no feed's.
func reason(resource, code string, params map[string]any) *msg.Error {
	// number is a whole number of params from 0 below a billion; absent says that params has none by that name.
	number := func(name string) (n int, ok, absent bool) {
		f, ok := params[name].(float64)
		_, there := params[name]
		return int(f), ok && f >= 0 && f < 1e9 && f == math.Trunc(f), !there
	}
	if code == "country_lookup_failed" { // the database is there and cannot be opened; Core says nothing of a missing one
		return msg.New(failedCountryOpen)
	}
	if resource == "geoip" || strings.HasPrefix(resource, "extra/geoip/") {
		switch status, ok, _ := number("status"); {
		case code != "http_status" || !ok || status < 100 || status > 999:
			return msg.New(failedCountryData)
		case status == 401:
			return msg.New(failedCountryKey)
		default:
			return msg.New(failedCountryState).With(map[string]any{"status": status})
		}
	}
	switch code {
	case "http_status":
		if status, ok, _ := number("status"); ok && status >= 100 && status <= 999 {
			return msg.New(failedHTTPStatus).With(map[string]any{"status": status})
		}
		return msg.New(failedDownload)
	case "converter_script_needed":
		kind, _ := params["kind"].(string)
		if slices.Contains([]string{"html", "xml", "json"}, kind) {
			return msg.New(failedScriptWanted).With(map[string]any{"kind": strings.ToUpper(kind)})
		}
	case "no_usable_entry":
		lines, ok, _ := number("lines")
		skipped, read, absent := number("skipped")
		switch {
		case !ok || lines == 0 || !read && !absent || skipped > lines:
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

// Kept is the FeedID of the feed that has only what it had before it failed, "" when the failure is no feed's or says nothing
// of that.
func (f Failure) Kept() string {
	id, ok := strings.CutPrefix(f.resource, "feed/")
	if !ok || f.code == "whois_partial" {
		return ""
	}
	return id
}

// Downloading says that it failed at the download: an Update asked for without one downloads such a feed again,
// but one that has its list and is on hold or never updated.
func (f Failure) Downloading() bool { return f.stage == "download" }

// ListFailure is a failure in Andaru's names.
type ListFailure struct {
	// ID, Name and Family are the list's. Without an ID it is that of the lists of the class Name together, or, without a
	// Name, one of what the lists share.
	ID, Name, Family string
	Feed             string // "" for the list as a whole, or its own entries
	// Countries are the codes of the list's countries that failed for this reason, when it is theirs.
	Countries []string
	Since     int64
	Reason    *msg.Error
	// OldSource says that what the feed has is from before its source was changed.
	OldSource bool
}

// Failed are the failures of what is on, in the lists' names. old are the feeds, by FeedID, that were not downloaded with
// success since their source changed.
func (s *Settings) Failed(failures []Failure, old map[string]bool) []ListFailure {
	lists := map[string]ListFailure{}
	for i := range s.IPLists {
		l := &s.IPLists[i]
		if !l.Enabled {
			continue
		}
		of := ListFailure{ID: l.ID, Name: l.Name, Family: l.Family}
		for _, id := range []string{"group/" + l.Family + ":" + l.Name, "ip-set/" + l.Name + "/" + l.Family, "feed/custom:" + l.Family + ":" + l.Name} {
			lists[id] = of
		}
		for _, f := range l.Feeds {
			if f.State != "disabled" {
				of.Feed = f.Name
				lists["feed/"+l.FeedID(f.Name)] = of
			}
		}
		of.Feed = ""
		for _, code := range l.Countries {
			of.Countries = []string{code}
			lists["feed/"+l.FeedID(CountryFeed(l.Name, code))] = of
		}
	}
	for _, class := range s.IPSettings.Combined {
		for _, family := range []string{"ipv4", "ipv6"} {
			lists["ip-aggregate/"+class+"/"+family] = ListFailure{Name: class, Family: family}
		}
	}
	var out []ListFailure
	for _, f := range failures {
		of, ok := lists[f.resource]
		if kind, _, _ := strings.Cut(f.resource, "/"); !ok && f.resource != "ip-set/feeds" && slices.Contains([]string{"feed", "group", "ip-aggregate", "ip-set"}, kind) {
			continue // of a list, a feed or a class that is off or gone, which the next Update sees
		}
		// Without its files a geoip feed fails to be read, as one whose download failed.
		if len(of.Countries) > 0 && f.code == "feed_fetch_failed" {
			f.reason = msg.New(failedCountryNone)
		}
		// All countries of a list mostly fail together, as do the files of the country data: once is enough.
		if len(of.Countries) > 0 || of.ID+of.Name == "" {
			if i := slices.IndexFunc(out, func(o ListFailure) bool {
				return o.ID == of.ID && o.Name == of.Name && (o.Countries == nil) == (of.Countries == nil) && reflect.DeepEqual(o.Reason, f.reason)
			}); i >= 0 {
				out[i].Countries, out[i].Since = append(out[i].Countries, of.Countries...), min(out[i].Since, f.since)
				continue
			}
		}
		of.Since, of.Reason, of.OldSource = f.since, f.reason, old[f.Kept()]
		out = append(out, of)
	}
	for i := range out {
		if out[i].Reason.Key == failedCountryNone {
			out[i].Reason = msg.New(failedCountryNone).With(map[string]any{"count": len(out[i].Countries)})
		}
	}
	return out
}
