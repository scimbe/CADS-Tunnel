//! The bound on a rekey drain, and where its two values come from.
//!
//! `ct-e2e/1` renews keys by building a new session ([`super::e2e::RekeyPolicy`]). The streams
//! that are open at that moment stay on the session they started on and run to their own end
//! under its keys; that session is *draining*. Without a bound a single long-lived stream
//! would keep one set of keys in use for as long as it likes, which is exactly what the rekey
//! policy exists to prevent. [`DrainPolicy`] is that bound: a time **and** a number of bytes,
//! counted from the moment the drain begins, and whichever is reached first ends the drain.
//!
//! There is no unbounded drain. A [`DrainPolicy`] can only be built from values inside
//! [`DRAIN_MIN_SECS`]..=[`DRAIN_MAX_SECS`] and [`DRAIN_MIN_BYTES`]..=[`DRAIN_MAX_BYTES`];
//! `0`, a negative number and every word for "no limit" are refused with a message that says
//! so. Tests that need a drain of two seconds get one from a constructor that exists only
//! under `cfg(test)` or the `test-support` feature, which no production build enables.
//!
//! The values have one source of truth, [`resolve`]: the default in this file, overridden by
//! the configuration file, overridden by the environment ([`ENV_DRAIN_MAX_SECS`],
//! [`ENV_DRAIN_MAX_BYTES`]), overridden by the command line. Each of the two values is
//! resolved on its own, and [`DrainSettings`] remembers where each came from so that `status`
//! and the start log can say it. A value that is set anywhere must be valid, also when a
//! higher layer overrides it: a broken configuration is reported, not hidden.

use std::fmt;
use std::time::Duration;

/// Default time bound of a drain: two hours, the largest value that is accepted (CTO
/// decision 29: no realistic transfer is reset for a key renewal).
pub const DRAIN_DEFAULT_SECS: u64 = 7200;
/// Default byte bound of a drain: 2 GiB, both directions together, the largest value that
/// is accepted.
pub const DRAIN_DEFAULT_BYTES: u64 = 2 << 30;
/// Smallest time bound that is accepted: 30 seconds.
pub const DRAIN_MIN_SECS: u64 = 30;
/// Largest time bound that is accepted: two hours.
pub const DRAIN_MAX_SECS: u64 = 2 * 3600;
/// Smallest byte bound that is accepted: 1 MiB.
pub const DRAIN_MIN_BYTES: u64 = 1 << 20;
/// Largest byte bound that is accepted: 2 GiB.
pub const DRAIN_MAX_BYTES: u64 = 2 << 30;
/// A drain that has used this share of either bound is announced in the log, once.
pub const DRAIN_WARN_PERCENT: u64 = 80;

/// Environment variable: the time bound in whole seconds.
pub const ENV_DRAIN_MAX_SECS: &str = "CT_REKEY_DRAIN_MAX_SECS";
/// Environment variable: the byte bound in bytes.
pub const ENV_DRAIN_MAX_BYTES: &str = "CT_REKEY_DRAIN_MAX_BYTES";
/// Command line option: the time bound in whole seconds.
pub const CLI_DRAIN_MAX_SECS: &str = "rekey-drain-max-secs";
/// Command line option: the byte bound in bytes.
pub const CLI_DRAIN_MAX_BYTES: &str = "rekey-drain-max-bytes";
/// The table of the configuration file that holds the two keys.
pub const FILE_TABLE: &str = "rekey";
/// Key of the time bound in the configuration file.
pub const FILE_DRAIN_MAX_SECS: &str = "drain_max_secs";
/// Key of the byte bound in the configuration file.
pub const FILE_DRAIN_MAX_BYTES: &str = "drain_max_bytes";

/// Which of the two bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainBound {
    /// The time since the drain began.
    Time,
    /// The bytes carried since the drain began.
    Bytes,
}

impl DrainBound {
    /// `time` or `bytes`: the word in logs, close reasons and `status`.
    pub fn label(self) -> &'static str {
        match self {
            DrainBound::Time => "time",
            DrainBound::Bytes => "bytes",
        }
    }
}

/// Where a draining session stands against its bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainState {
    /// Below [`DRAIN_WARN_PERCENT`] of both bounds.
    Within,
    /// At or past [`DRAIN_WARN_PERCENT`] of this bound, below both bounds.
    Warn(DrainBound),
    /// This bound is reached: the drain is over.
    Over(DrainBound),
}

/// How long, and for how many bytes, a session past its key bound may go on finishing the
/// streams it carries. Always bounded; see the module documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainPolicy {
    max_age: Duration,
    max_bytes: u64,
}

impl DrainPolicy {
    /// The product default: 2 hours or 2 GiB, whichever comes first.
    pub const DEFAULT: DrainPolicy =
        DrainPolicy { max_age: Duration::from_secs(DRAIN_DEFAULT_SECS), max_bytes: DRAIN_DEFAULT_BYTES };

    /// A policy of `secs` seconds and `bytes` bytes. Both must be inside the accepted range.
    pub fn new(secs: u64, bytes: u64) -> Result<Self, DrainError> {
        check(DrainParam::Secs, DrainSource::Default, secs)?;
        check(DrainParam::Bytes, DrainSource::Default, bytes)?;
        Ok(Self { max_age: Duration::from_secs(secs), max_bytes: bytes })
    }

    /// A policy outside the accepted range, for tests that cannot wait thirty seconds. It is
    /// still bounded: zero is raised to one millisecond and one byte.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests(max_age: Duration, max_bytes: u64) -> Self {
        Self { max_age: max_age.max(Duration::from_millis(1)), max_bytes: max_bytes.max(1) }
    }

    /// The time bound.
    pub fn max_age(&self) -> Duration {
        self.max_age
    }

    /// The byte bound.
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Where a session stands that has been draining for `age` and has carried `bytes` since
    /// the drain began. A bound that is reached wins over a warning; of two bounds that are
    /// reached at once, time is named.
    pub fn state(&self, age: Duration, bytes: u64) -> DrainState {
        if age >= self.max_age {
            return DrainState::Over(DrainBound::Time);
        }
        if bytes >= self.max_bytes {
            return DrainState::Over(DrainBound::Bytes);
        }
        // u128: neither product can overflow, whatever the test constructor was given.
        if age.as_millis() * 100 >= self.max_age.as_millis() * u128::from(DRAIN_WARN_PERCENT) {
            return DrainState::Warn(DrainBound::Time);
        }
        if u128::from(bytes) * 100 >= u128::from(self.max_bytes) * u128::from(DRAIN_WARN_PERCENT) {
            return DrainState::Warn(DrainBound::Bytes);
        }
        DrainState::Within
    }
}

impl Default for DrainPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Where a value came from. The order is the precedence, lowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DrainSource {
    /// The default in the code.
    Default,
    /// The configuration file (`wrap.toml`, table `[rekey]`).
    File,
    /// The environment.
    Env,
    /// The command line.
    Cli,
}

impl DrainSource {
    /// `default`, `file`, `env` or `cli`: the word `status` shows.
    pub fn label(self) -> &'static str {
        match self {
            DrainSource::Default => "default",
            DrainSource::File => "file",
            DrainSource::Env => "env",
            DrainSource::Cli => "cli",
        }
    }
}

/// Which of the two values an error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainParam {
    /// The time bound.
    Secs,
    /// The byte bound.
    Bytes,
}

impl DrainParam {
    fn range(self) -> (u64, u64, u64) {
        match self {
            DrainParam::Secs => (DRAIN_MIN_SECS, DRAIN_MAX_SECS, DRAIN_DEFAULT_SECS),
            DrainParam::Bytes => (DRAIN_MIN_BYTES, DRAIN_MAX_BYTES, DRAIN_DEFAULT_BYTES),
        }
    }

    fn unit(self) -> &'static str {
        match self {
            DrainParam::Secs => "seconds",
            DrainParam::Bytes => "bytes",
        }
    }

    /// The name a user set this value under at `source`.
    pub fn name_at(self, source: DrainSource) -> String {
        match (source, self) {
            (DrainSource::Cli, DrainParam::Secs) => format!("--{CLI_DRAIN_MAX_SECS}"),
            (DrainSource::Cli, DrainParam::Bytes) => format!("--{CLI_DRAIN_MAX_BYTES}"),
            (DrainSource::Env, DrainParam::Secs) => ENV_DRAIN_MAX_SECS.to_string(),
            (DrainSource::Env, DrainParam::Bytes) => ENV_DRAIN_MAX_BYTES.to_string(),
            (DrainSource::File, DrainParam::Secs) => format!("wrap.toml [{FILE_TABLE}] {FILE_DRAIN_MAX_SECS}"),
            (DrainSource::File, DrainParam::Bytes) => format!("wrap.toml [{FILE_TABLE}] {FILE_DRAIN_MAX_BYTES}"),
            (DrainSource::Default, DrainParam::Secs) => "rekey drain time".to_string(),
            (DrainSource::Default, DrainParam::Bytes) => "rekey drain bytes".to_string(),
        }
    }
}

/// What is wrong with a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainFault {
    /// `0`, a negative number or a word for "no limit".
    Unbounded,
    /// Not a whole number.
    NotANumber,
    /// A number below the accepted range.
    TooSmall,
    /// A number above the accepted range.
    TooLarge,
}

/// A drain value that is not accepted. Its text names the option, variable or key, the value
/// as it was given, what is wrong with it and what is allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainError {
    /// Which value.
    pub param: DrainParam,
    /// Where it was set.
    pub source: DrainSource,
    /// The value as given.
    pub given: String,
    /// What is wrong with it.
    pub fault: DrainFault,
}

impl fmt::Display for DrainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (min, max, default) = self.param.range();
        let unit = self.param.unit();
        let what = match self.fault {
            DrainFault::Unbounded => "a rekey drain is never unbounded".to_string(),
            DrainFault::NotANumber => format!("not a whole number of {unit}"),
            DrainFault::TooSmall => format!("below the minimum of {min} {unit}"),
            DrainFault::TooLarge => format!("above the maximum of {max} {unit}"),
        };
        write!(
            f,
            "{} = {:?}: {what}; allowed are {min} to {max} {unit} (default {default})",
            self.param.name_at(self.source),
            self.given
        )
    }
}

impl std::error::Error for DrainError {}

fn check(param: DrainParam, source: DrainSource, value: u64) -> Result<u64, DrainError> {
    let (min, max, _) = param.range();
    let fault = if value == 0 {
        DrainFault::Unbounded
    } else if value < min {
        DrainFault::TooSmall
    } else if value > max {
        DrainFault::TooLarge
    } else {
        return Ok(value);
    };
    Err(DrainError { param, source, given: value.to_string(), fault })
}

/// The words people write when they mean "no limit". All of them are refused as such, so the
/// message can say why instead of "not a number".
const UNBOUNDED_WORDS: [&str; 10] = ["unlimited", "unbounded", "infinite", "infinity", "inf", "none", "off", "never", "no", "max"];

fn parse(param: DrainParam, source: DrainSource, text: &str) -> Result<u64, DrainError> {
    let err = |fault| DrainError { param, source, given: text.to_string(), fault };
    let trimmed = text.trim();
    if trimmed.is_empty() || UNBOUNDED_WORDS.iter().any(|w| trimmed.eq_ignore_ascii_case(w)) {
        return Err(err(DrainFault::Unbounded));
    }
    if let Some(negative) = trimmed.strip_prefix('-') {
        // -1 is the usual spelling of "no limit"; any negative number is one.
        let digits = !negative.is_empty() && negative.bytes().all(|b| b.is_ascii_digit());
        return Err(err(if digits { DrainFault::Unbounded } else { DrainFault::NotANumber }));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err(DrainFault::NotANumber));
    }
    // Digits only, and still not a u64: larger than anything that is allowed.
    let value = trimmed.parse::<u64>().map_err(|_| err(DrainFault::TooLarge))?;
    check(param, source, value).map_err(|e| DrainError { given: text.to_string(), ..e })
}

/// Everything that was set, layer by layer. `None`: not set at that layer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DrainInputs<'a> {
    /// `--rekey-drain-max-secs`.
    pub cli_secs: Option<&'a str>,
    /// `--rekey-drain-max-bytes`.
    pub cli_bytes: Option<&'a str>,
    /// `CT_REKEY_DRAIN_MAX_SECS`.
    pub env_secs: Option<&'a str>,
    /// `CT_REKEY_DRAIN_MAX_BYTES`.
    pub env_bytes: Option<&'a str>,
    /// `[rekey] drain_max_secs` of the configuration file.
    pub file_secs: Option<u64>,
    /// `[rekey] drain_max_bytes` of the configuration file.
    pub file_bytes: Option<u64>,
}

/// The policy in effect and where each of its two values came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainSettings {
    /// The policy.
    pub policy: DrainPolicy,
    /// Where the time bound came from.
    pub secs_source: DrainSource,
    /// Where the byte bound came from.
    pub bytes_source: DrainSource,
}

impl DrainSettings {
    /// The defaults, from the code.
    pub const DEFAULT: DrainSettings =
        DrainSettings { policy: DrainPolicy::DEFAULT, secs_source: DrainSource::Default, bytes_source: DrainSource::Default };

    /// One line for the start log.
    pub fn describe(&self) -> String {
        format!(
            "a session past its key bound finishes its streams for at most {} s ({}) or {} bytes ({}), whichever comes first; warning at {DRAIN_WARN_PERCENT} %",
            self.policy.max_age.as_secs(),
            self.secs_source.label(),
            self.policy.max_bytes,
            self.bytes_source.label(),
        )
    }
}

impl Default for DrainSettings {
    fn default() -> Self {
        Self::DEFAULT
    }
}

fn resolve_one(
    param: DrainParam,
    cli: Option<&str>,
    env: Option<&str>,
    file: Option<u64>,
) -> Result<(u64, DrainSource), DrainError> {
    // Every layer that is set is checked, the overridden ones too.
    let file = file.map(|v| check(param, DrainSource::File, v)).transpose()?;
    let env = env.map(|v| parse(param, DrainSource::Env, v)).transpose()?;
    let cli = cli.map(|v| parse(param, DrainSource::Cli, v)).transpose()?;
    Ok(match (cli, env, file) {
        (Some(v), _, _) => (v, DrainSource::Cli),
        (None, Some(v), _) => (v, DrainSource::Env),
        (None, None, Some(v)) => (v, DrainSource::File),
        (None, None, None) => (param.range().2, DrainSource::Default),
    })
}

/// The one place the two values are decided: command line over environment over file over
/// default, each value on its own. The first value that is not accepted is the error.
pub fn resolve(inputs: &DrainInputs<'_>) -> Result<DrainSettings, DrainError> {
    let (secs, secs_source) = resolve_one(DrainParam::Secs, inputs.cli_secs, inputs.env_secs, inputs.file_secs)?;
    let (bytes, bytes_source) = resolve_one(DrainParam::Bytes, inputs.cli_bytes, inputs.env_bytes, inputs.file_bytes)?;
    Ok(DrainSettings {
        policy: DrainPolicy { max_age: Duration::from_secs(secs), max_bytes: bytes },
        secs_source,
        bytes_source,
    })
}

/// Check the two values of a configuration file on their own (what `expose init` does before
/// it stores the file).
pub fn check_file(secs: Option<u64>, bytes: Option<u64>) -> Result<(), DrainError> {
    resolve(&DrainInputs { file_secs: secs, file_bytes: bytes, ..DrainInputs::default() }).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    #[test]
    fn the_default_is_two_hours_or_2_gib_the_largest_values_of_the_range() {
        let d = DrainPolicy::DEFAULT;
        assert_eq!(d.max_age(), Duration::from_secs(7200));
        assert_eq!(d.max_bytes(), 2048 * MIB);
        assert_eq!((DRAIN_DEFAULT_SECS, DRAIN_DEFAULT_BYTES), (DRAIN_MAX_SECS, DRAIN_MAX_BYTES));
        assert_eq!(DrainPolicy::new(DRAIN_DEFAULT_SECS, DRAIN_DEFAULT_BYTES), Ok(d));
        assert_eq!(DrainPolicy::default(), d);
        assert_eq!(
            resolve(&DrainInputs::default()),
            Ok(DrainSettings { policy: d, secs_source: DrainSource::Default, bytes_source: DrainSource::Default })
        );
    }

    #[test]
    fn the_edges_of_the_range_are_accepted_and_one_past_them_is_not() {
        assert_eq!((DRAIN_MIN_SECS, DRAIN_MAX_SECS), (30, 7200));
        assert_eq!((DRAIN_MIN_BYTES, DRAIN_MAX_BYTES), (MIB, 2048 * MIB));
        for secs in [DRAIN_MIN_SECS, DRAIN_MIN_SECS + 1, DRAIN_MAX_SECS - 1, DRAIN_MAX_SECS] {
            assert_eq!(DrainPolicy::new(secs, DRAIN_DEFAULT_BYTES).map(|p| p.max_age().as_secs()), Ok(secs));
        }
        for bytes in [DRAIN_MIN_BYTES, DRAIN_MIN_BYTES + 1, DRAIN_MAX_BYTES - 1, DRAIN_MAX_BYTES] {
            assert_eq!(DrainPolicy::new(DRAIN_DEFAULT_SECS, bytes).map(|p| p.max_bytes()), Ok(bytes));
        }
        let fault = |secs, bytes| DrainPolicy::new(secs, bytes).map_err(|e| (e.param, e.fault));
        assert_eq!(fault(DRAIN_MIN_SECS - 1, DRAIN_DEFAULT_BYTES), Err((DrainParam::Secs, DrainFault::TooSmall)));
        assert_eq!(fault(DRAIN_MAX_SECS + 1, DRAIN_DEFAULT_BYTES), Err((DrainParam::Secs, DrainFault::TooLarge)));
        assert_eq!(fault(DRAIN_DEFAULT_SECS, DRAIN_MIN_BYTES - 1), Err((DrainParam::Bytes, DrainFault::TooSmall)));
        assert_eq!(fault(DRAIN_DEFAULT_SECS, DRAIN_MAX_BYTES + 1), Err((DrainParam::Bytes, DrainFault::TooLarge)));
        assert_eq!(fault(u64::MAX, DRAIN_DEFAULT_BYTES), Err((DrainParam::Secs, DrainFault::TooLarge)));
        assert_eq!(fault(DRAIN_DEFAULT_SECS, u64::MAX), Err((DrainParam::Bytes, DrainFault::TooLarge)));
    }

    #[test]
    fn zero_and_every_word_for_no_limit_are_refused_as_unbounded() {
        assert_eq!(DrainPolicy::new(0, DRAIN_DEFAULT_BYTES).map_err(|e| e.fault), Err(DrainFault::Unbounded));
        assert_eq!(DrainPolicy::new(DRAIN_DEFAULT_SECS, 0).map_err(|e| e.fault), Err(DrainFault::Unbounded));
        assert_eq!(check_file(Some(0), None).map_err(|e| (e.source, e.fault)), Err((DrainSource::File, DrainFault::Unbounded)));
        assert_eq!(check_file(None, Some(0)).map_err(|e| (e.source, e.fault)), Err((DrainSource::File, DrainFault::Unbounded)));
        for word in ["0", "00", " 0 ", "", "  ", "-1", "-600", "unlimited", "Unbounded", "INFINITE", "infinity", "inf", "none", "off", "never", "no", "max"] {
            for (secs, bytes) in [(Some(word), None), (None, Some(word))] {
                for cli in [true, false] {
                    let inputs = if cli {
                        DrainInputs { cli_secs: secs, cli_bytes: bytes, ..DrainInputs::default() }
                    } else {
                        DrainInputs { env_secs: secs, env_bytes: bytes, ..DrainInputs::default() }
                    };
                    let e = resolve(&inputs).expect_err(word);
                    assert_eq!(e.fault, DrainFault::Unbounded, "{word:?}");
                    assert_eq!(e.source, if cli { DrainSource::Cli } else { DrainSource::Env });
                    assert_eq!(e.param, if secs.is_some() { DrainParam::Secs } else { DrainParam::Bytes });
                    assert!(e.to_string().contains("never unbounded"), "{e}");
                }
            }
        }
    }

    #[test]
    fn what_is_not_a_whole_number_is_refused_and_nothing_is_guessed() {
        for text in ["10m", "600s", "1h", "256MiB", "1e3", "0x100", "12.5", "+600", "6 00", "six", "-", "--1", "-1.5", "١٢٣"] {
            let e = resolve(&DrainInputs { env_secs: Some(text), ..DrainInputs::default() }).expect_err(text);
            assert_eq!((e.fault, e.source, e.param), (DrainFault::NotANumber, DrainSource::Env, DrainParam::Secs), "{text:?}");
            let e = resolve(&DrainInputs { cli_bytes: Some(text), ..DrainInputs::default() }).expect_err(text);
            assert_eq!((e.fault, e.source, e.param), (DrainFault::NotANumber, DrainSource::Cli, DrainParam::Bytes), "{text:?}");
        }
        // More digits than a u64 holds is a number, and too large.
        let e = resolve(&DrainInputs { cli_secs: Some("99999999999999999999999"), ..DrainInputs::default() }).unwrap_err();
        assert_eq!(e.fault, DrainFault::TooLarge);
        // Surrounding blanks are not a reason to refuse a number.
        let ok = resolve(&DrainInputs { env_secs: Some(" 45\n"), ..DrainInputs::default() }).unwrap();
        assert_eq!(ok.policy.max_age(), Duration::from_secs(45));
    }

    #[test]
    fn the_command_line_wins_over_the_environment_over_the_file_over_the_default() {
        let all = DrainInputs {
            cli_secs: Some("31"),
            cli_bytes: Some("1048577"),
            env_secs: Some("32"),
            env_bytes: Some("1048578"),
            file_secs: Some(33),
            file_bytes: Some(1_048_579),
        };
        let got = |i: &DrainInputs<'_>| {
            let s = resolve(i).unwrap();
            (s.policy.max_age().as_secs(), s.secs_source, s.policy.max_bytes(), s.bytes_source)
        };
        assert_eq!(got(&all), (31, DrainSource::Cli, 1_048_577, DrainSource::Cli));
        let no_cli = DrainInputs { cli_secs: None, cli_bytes: None, ..all };
        assert_eq!(got(&no_cli), (32, DrainSource::Env, 1_048_578, DrainSource::Env));
        let file_only = DrainInputs { env_secs: None, env_bytes: None, ..no_cli };
        assert_eq!(got(&file_only), (33, DrainSource::File, 1_048_579, DrainSource::File));
        assert_eq!(got(&DrainInputs::default()), (7200, DrainSource::Default, 2048 * MIB, DrainSource::Default));
        // Each value on its own: the time from the command line, the bytes from the file.
        let mixed = DrainInputs { cli_secs: Some("40"), file_bytes: Some(2 * MIB), ..DrainInputs::default() };
        assert_eq!(got(&mixed), (40, DrainSource::Cli, 2 * MIB, DrainSource::File));
        let mixed = DrainInputs { env_bytes: Some("3145728"), file_secs: Some(90), file_bytes: Some(2 * MIB), ..DrainInputs::default() };
        assert_eq!(got(&mixed), (90, DrainSource::File, 3 * MIB, DrainSource::Env));
        assert!(DrainSource::Cli > DrainSource::Env && DrainSource::Env > DrainSource::File && DrainSource::File > DrainSource::Default);
    }

    #[test]
    fn a_bad_value_is_an_error_also_where_a_higher_layer_overrides_it() {
        let e = resolve(&DrainInputs { cli_secs: Some("60"), env_secs: Some("0"), ..DrainInputs::default() }).unwrap_err();
        assert_eq!((e.source, e.fault), (DrainSource::Env, DrainFault::Unbounded));
        let e = resolve(&DrainInputs { cli_bytes: Some("2097152"), file_bytes: Some(5), ..DrainInputs::default() }).unwrap_err();
        assert_eq!((e.source, e.param, e.fault), (DrainSource::File, DrainParam::Bytes, DrainFault::TooSmall));
        let e = resolve(&DrainInputs { env_secs: Some("60"), file_secs: Some(7201), ..DrainInputs::default() }).unwrap_err();
        assert_eq!((e.source, e.fault), (DrainSource::File, DrainFault::TooLarge));
    }

    #[test]
    fn the_message_names_the_setting_the_value_the_fault_and_what_is_allowed() {
        let text = |i: DrainInputs<'_>| resolve(&i).unwrap_err().to_string();
        assert_eq!(
            text(DrainInputs { env_secs: Some("0"), ..DrainInputs::default() }),
            "CT_REKEY_DRAIN_MAX_SECS = \"0\": a rekey drain is never unbounded; allowed are 30 to 7200 seconds (default 7200)"
        );
        assert_eq!(
            text(DrainInputs { cli_bytes: Some("unlimited"), ..DrainInputs::default() }),
            "--rekey-drain-max-bytes = \"unlimited\": a rekey drain is never unbounded; allowed are 1048576 to 2147483648 bytes (default 2147483648)"
        );
        assert_eq!(
            text(DrainInputs { cli_secs: Some("10m"), ..DrainInputs::default() }),
            "--rekey-drain-max-secs = \"10m\": not a whole number of seconds; allowed are 30 to 7200 seconds (default 7200)"
        );
        assert_eq!(
            text(DrainInputs { file_secs: Some(29), ..DrainInputs::default() }),
            "wrap.toml [rekey] drain_max_secs = \"29\": below the minimum of 30 seconds; allowed are 30 to 7200 seconds (default 7200)"
        );
        assert_eq!(
            text(DrainInputs { file_bytes: Some(2_147_483_649), ..DrainInputs::default() }),
            "wrap.toml [rekey] drain_max_bytes = \"2147483649\": above the maximum of 2147483648 bytes; allowed are 1048576 to 2147483648 bytes (default 2147483648)"
        );
        assert_eq!(
            text(DrainInputs { env_bytes: Some("12"), ..DrainInputs::default() }),
            "CT_REKEY_DRAIN_MAX_BYTES = \"12\": below the minimum of 1048576 bytes; allowed are 1048576 to 2147483648 bytes (default 2147483648)"
        );
    }

    #[test]
    fn a_drain_is_over_at_either_bound_and_not_before() {
        let p = DrainPolicy::new(600, 256 * MIB).unwrap();
        let s = Duration::from_secs;
        assert_eq!(p.state(Duration::ZERO, 0), DrainState::Within);
        assert_eq!(p.state(s(479), 0), DrainState::Within);
        assert_eq!(p.state(Duration::from_millis(479_999), 0), DrainState::Within);
        assert_eq!(p.state(s(480), 0), DrainState::Warn(DrainBound::Time), "80 % of the time");
        assert_eq!(p.state(s(599), 0), DrainState::Warn(DrainBound::Time));
        assert_eq!(p.state(Duration::from_millis(599_999), 0), DrainState::Warn(DrainBound::Time));
        assert_eq!(p.state(s(600), 0), DrainState::Over(DrainBound::Time));
        assert_eq!(p.state(s(100_000), 0), DrainState::Over(DrainBound::Time));
        // 80 % of 256 MiB is not a whole number of bytes: the first byte count at or past it.
        let warn_at = (256 * MIB * 80).div_ceil(100);
        assert_eq!(warn_at, 214_748_365);
        assert_eq!(p.state(Duration::ZERO, warn_at - 1), DrainState::Within);
        assert_eq!(p.state(Duration::ZERO, warn_at), DrainState::Warn(DrainBound::Bytes), "80 % of the bytes");
        assert_eq!(p.state(Duration::ZERO, 256 * MIB - 1), DrainState::Warn(DrainBound::Bytes));
        assert_eq!(p.state(Duration::ZERO, 256 * MIB), DrainState::Over(DrainBound::Bytes));
        assert_eq!(p.state(Duration::ZERO, u64::MAX), DrainState::Over(DrainBound::Bytes));
        // Whichever comes first: one bound reached is enough, the other may be untouched.
        assert_eq!(p.state(s(600), 1), DrainState::Over(DrainBound::Time));
        assert_eq!(p.state(s(1), 256 * MIB), DrainState::Over(DrainBound::Bytes));
        // A reached bound wins over a warning of the other; both reached: time is named.
        assert_eq!(p.state(s(500), 256 * MIB), DrainState::Over(DrainBound::Bytes));
        assert_eq!(p.state(s(600), warn_at), DrainState::Over(DrainBound::Time));
        assert_eq!(p.state(s(600), 256 * MIB), DrainState::Over(DrainBound::Time));
        assert_eq!(p.state(s(480), warn_at), DrainState::Warn(DrainBound::Time));
    }

    #[test]
    fn the_test_constructor_is_bounded_too() {
        let p = DrainPolicy::for_tests(Duration::ZERO, 0);
        assert_eq!((p.max_age(), p.max_bytes()), (Duration::from_millis(1), 1));
        assert_eq!(p.state(Duration::from_millis(1), 0), DrainState::Over(DrainBound::Time));
        assert_eq!(p.state(Duration::ZERO, 1), DrainState::Over(DrainBound::Bytes));
        let huge = DrainPolicy::for_tests(Duration::MAX, u64::MAX);
        assert_eq!(huge.state(Duration::from_secs(1), 1), DrainState::Within, "no overflow in the warning arithmetic");
    }

    #[test]
    fn labels_and_the_start_line() {
        assert_eq!(
            [DrainSource::Default, DrainSource::File, DrainSource::Env, DrainSource::Cli].map(DrainSource::label),
            ["default", "file", "env", "cli"]
        );
        assert_eq!([DrainBound::Time, DrainBound::Bytes].map(DrainBound::label), ["time", "bytes"]);
        let s = resolve(&DrainInputs { env_secs: Some("120"), ..DrainInputs::default() }).unwrap();
        assert_eq!(
            s.describe(),
            "a session past its key bound finishes its streams for at most 120 s (env) or 2147483648 bytes (default), whichever comes first; warning at 80 %"
        );
    }
}
