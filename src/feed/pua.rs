//! Eligibility for records in optional PUA databases.
use std::io;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum PuaPolicy {
    #[default]
    Disabled,
    All,
    Include(String),
    Exclude(String),
}

impl PuaPolicy {
    pub fn from_categories(
        enabled: bool,
        include: &[String],
        exclude: &[String],
    ) -> io::Result<Self> {
        if !enabled {
            return Ok(Self::Disabled);
        }
        // Clamd searches for the full configured sequence, with a dot at each end.
        let sequence = |categories: &[String]| format!(".{}.", categories.join("."));
        match (include.is_empty(), exclude.is_empty()) {
            (true, true) => Ok(Self::All),
            (false, true) => Ok(Self::Include(sequence(include))),
            (true, false) => Ok(Self::Exclude(sequence(exclude))),
            (false, false) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ExcludePUA and IncludePUA cannot be used at the same time",
            )),
        }
    }

    pub fn enabled(&self) -> bool {
        !matches!(self, Self::Disabled)
    }

    pub fn allows(&self, name: &str) -> bool {
        let (sequence, include) = match self {
            Self::Disabled => return false,
            Self::All => return true,
            Self::Include(sequence) => (sequence, true),
            Self::Exclude(sequence) => (sequence, false),
        };
        let Some(suffix) = name.strip_prefix("PUA.") else {
            return false;
        };
        let Some(last_dot) = suffix.rfind('.') else {
            return false;
        };
        // The stock 32-byte category buffer includes both boundary dots and a NUL.
        if last_dot >= 30 {
            return false;
        }
        name[3..=4 + last_dot].contains(sequence) == include
    }
}
