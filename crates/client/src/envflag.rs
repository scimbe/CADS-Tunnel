//! Strict parsing of operator env knobs (#905): a mistyped value is a startup error, never a
//! silent fall-back to some other behaviour.

/// A boolean flag. `1`/`true`/`yes`/`on` -> true; `0`/`false`/`no`/`off`, empty or unset ->
/// false (case-insensitive, surrounding blanks ignored: the same vocabulary the control plane's
/// `env_flag` accepts as true). Anything else is an error naming the variable.
pub fn parse_flag(name: &str, raw: Option<&str>) -> Result<bool, String> {
    match raw.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "0" | "false" | "no" | "off") => Ok(false),
        Some("1" | "true" | "yes" | "on") => Ok(true),
        Some(_) => Err(format!(
            "invalid {name}={:?} -- expected one of 1/true/yes/on (enabled) or 0/false/no/off \
             or unset/empty (disabled)",
            raw.unwrap_or_default()
        )),
    }
}

/// [`parse_flag`] on the process environment.
pub fn env_flag(name: &str) -> Result<bool, String> {
    parse_flag(name, std::env::var(name).ok().as_deref())
}

/// A positive integer. Unset or empty -> `default`; unparsable or zero is an error.
pub fn parse_positive(name: &str, raw: Option<&str>, default: usize) -> Result<usize, String> {
    match raw {
        None | Some("") => Ok(default),
        Some(s) => s
            .parse::<usize>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| format!("invalid {name}={s:?} -- expected a positive integer")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_vocabulary() {
        for t in ["1", "true", "TRUE", "yes", "on", " On "] {
            assert_eq!(parse_flag("X", Some(t)), Ok(true), "{t:?}");
        }
        for f in [None, Some(""), Some("0"), Some("false"), Some("no"), Some("OFF")] {
            assert_eq!(parse_flag("X", f), Ok(false), "{f:?}");
        }
        for bad in ["2", "maybe", "tcp"] {
            assert!(parse_flag("CT_X", Some(bad)).unwrap_err().contains("CT_X"));
        }
    }

    #[test]
    fn positive_integers() {
        assert_eq!(parse_positive("X", None, 30), Ok(30));
        assert_eq!(parse_positive("X", Some(""), 30), Ok(30));
        assert_eq!(parse_positive("X", Some("7"), 30), Ok(7));
        for bad in ["0", "abc", "-1", "1.5"] {
            assert!(parse_positive("X", Some(bad), 30).is_err(), "{bad:?}");
        }
    }
}
