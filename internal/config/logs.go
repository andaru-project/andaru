package config

// logSettings is how long the journal keeps logs. Without it the image's default applies, 30 days.
type logSettings struct {
	RetentionDays int `json:"retentionDays"`
}
