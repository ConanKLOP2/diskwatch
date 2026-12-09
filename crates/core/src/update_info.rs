//! What an agent may learn about an update, and ask for (D115). Words only: no path of the
//! update folder is ever part of it.

/// The states an update can be in, as the agent reads them.
pub const STATES: [&str; 5] = ["off", "checking", "none", "newer", "error"];

/// Most files and longest file name passed on.
pub const MAX_FILES: usize = 4;
pub const MAX_NAME_CHARS: usize = 64;

/// Where the update stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateInfo {
    /// One of `STATES`.
    pub state: String,
    /// The files of the newer build (`newer` only), by name.
    pub files: Vec<String>,
    /// An earlier request is still waiting for the user to decide.
    pub asked: bool,
}

impl Default for UpdateInfo {
    fn default() -> Self {
        Self::off()
    }
}

impl UpdateInfo {
    /// No update folder: the feature is off.
    pub fn off() -> Self {
        Self {
            state: "off".to_string(),
            files: Vec::new(),
            asked: false,
        }
    }

    /// The same, kept to what is allowed on the wire: a known state, a few short names.
    pub fn clamped(mut self) -> Self {
        if !STATES.contains(&self.state.as_str()) {
            self.state = "error".to_string();
        }
        self.files.truncate(MAX_FILES);
        for f in &mut self.files {
            *f = f.chars().take(MAX_NAME_CHARS).collect();
        }
        if self.state != "newer" {
            self.files.clear();
        }
        self
    }
}

/// What asking for an update answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateAnswer {
    /// The user is asked now; nothing is installed until they press Install.
    Asked,
    /// An earlier request is still waiting.
    AlreadyAsked,
    NothingNewer,
    /// No update folder, or the app does not offer updates.
    Off,
}

impl UpdateAnswer {
    pub fn word(self) -> &'static str {
        match self {
            UpdateAnswer::Asked => "asked",
            UpdateAnswer::AlreadyAsked => "already_asked",
            UpdateAnswer::NothingNewer => "nothing_newer",
            UpdateAnswer::Off => "off",
        }
    }

    pub fn from_word(word: &str) -> Option<Self> {
        [
            UpdateAnswer::Asked,
            UpdateAnswer::AlreadyAsked,
            UpdateAnswer::NothingNewer,
            UpdateAnswer::Off,
        ]
        .into_iter()
        .find(|a| a.word() == word)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamping_keeps_a_known_state_and_a_few_short_names() {
        let long = "x".repeat(500);
        let info = UpdateInfo {
            state: "newer".into(),
            files: vec![
                long,
                "a".into(),
                "b".into(),
                "c".into(),
                "d".into(),
                "e".into(),
            ],
            asked: true,
        }
        .clamped();
        assert_eq!(info.files.len(), MAX_FILES);
        assert_eq!(info.files[0].chars().count(), MAX_NAME_CHARS);
        assert!(info.asked);
        let odd = UpdateInfo {
            state: r"D:\build says hello".into(),
            files: vec!["a".into()],
            asked: false,
        }
        .clamped();
        assert_eq!((odd.state.as_str(), odd.files.len()), ("error", 0));
        // only a newer build has files
        let none = UpdateInfo {
            state: "none".into(),
            files: vec!["a".into()],
            asked: false,
        }
        .clamped();
        assert!(none.files.is_empty());
    }

    #[test]
    fn answers_round_trip_through_their_words() {
        for a in [
            UpdateAnswer::Asked,
            UpdateAnswer::AlreadyAsked,
            UpdateAnswer::NothingNewer,
            UpdateAnswer::Off,
        ] {
            assert_eq!(UpdateAnswer::from_word(a.word()), Some(a));
        }
        assert_eq!(UpdateAnswer::from_word("install"), None);
        assert_eq!(UpdateInfo::default(), UpdateInfo::off());
    }
}
