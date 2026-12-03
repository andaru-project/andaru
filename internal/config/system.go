package config

// systemSettings are the settings of Andaru itself.
type systemSettings struct {
	History historySettings `json:"history"`
}

// historySettings bound the history of saved versions (#402).
type historySettings struct {
	// KeepSavedVersions is how many of the newest saved versions the history keeps. The versions an apply or a
	// rollback needs are kept besides them.
	KeepSavedVersions int `json:"keepSavedVersions"`
}

// How many saved versions the history keeps while the system settings are unset, and the bounds of the setting,
// which the schema holds too.
const (
	DefaultKeepSavedVersions = 100
	MinKeepSavedVersions     = 10
	MaxKeepSavedVersions     = 100000
)
