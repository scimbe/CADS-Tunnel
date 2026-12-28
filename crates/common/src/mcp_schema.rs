//! The argument schema of an MCP tool: what `tools/list` advertises as `inputSchema`, and what
//! `tools/call` checks the arguments against before a handler runs.
//!
//! MCP requires every tool to describe its parameters as a JSON Schema object. A tool list that
//! names only `name` and `description` leaves a client (a model choosing a tool, or a program
//! building the call) to guess the argument names, and a guess is either a failed call or a call
//! with arguments nobody meant to pass. So [`crate::mcp::ToolRegistry::register`] takes a
//! [`Schema`], and a tool without one cannot be registered.
//!
//! The schema language is a deliberately small subset of JSON Schema (draft 2020-12 keywords):
//! `type` (`object`, `string`, `integer`, `number`, `boolean`, `array`), `properties`, `required`,
//! `additionalProperties` (`false` only, which every object here is), `items`, `enum` (strings),
//! `minLength`/`maxLength`, `minimum`/`maximum`, `maxItems` and `description`. That is enough for
//! every tool in this workspace and small enough to check completely: [`Schema::check`] enforces
//! every keyword it accepts, so what a tool advertises is exactly what it is held to. A schema
//! that uses anything else is refused by [`Schema::from_json`] rather than half-enforced.
//!
//! Two ways to get one:
//! - [`Schema::object`] with [`Prop`] builders, for tools written here: valid by construction.
//! - [`Schema::from_json`], for a schema that arrives from elsewhere (a peer's `tools/list`):
//!   checked against the subset, with a depth and size limit, before it is used for anything.

use serde_json::{json, Map, Value};

/// How deeply object and array schemas may nest. Every tool in this workspace needs two levels;
/// the limit exists so a schema from a peer cannot make checking it expensive.
pub const MAX_SCHEMA_DEPTH: usize = 6;
/// The most properties one object schema may declare.
pub const MAX_SCHEMA_PROPERTIES: usize = 64;
/// The largest serialized schema [`Schema::from_json`] accepts, in bytes.
pub const MAX_SCHEMA_BYTES: usize = 16 * 1024;
/// The longest property name.
const MAX_PROPERTY_NAME: usize = 64;
/// The longest `description` of a property or schema.
const MAX_DESCRIPTION: usize = 1024;
/// The most values one `enum` may list.
const MAX_ENUM_VALUES: usize = 64;

/// The type of one property.
#[derive(Clone, Debug, PartialEq)]
enum Kind {
    String { min_len: Option<u64>, max_len: Option<u64>, one_of: Option<Vec<String>> },
    Integer { minimum: Option<i64>, maximum: Option<i64> },
    Number { minimum: Option<f64>, maximum: Option<f64> },
    Boolean,
    /// `None`: any object (its fields are the tool's own business, e.g. a signed record it
    /// decodes and verifies itself). `Some`: an object held to this schema.
    Object(Option<Box<Schema>>),
    Array { items: Box<Prop>, max_items: Option<u64> },
}

/// One property of an object schema.
#[derive(Clone, Debug, PartialEq)]
pub struct Prop {
    kind: Kind,
    description: Option<String>,
}

impl Prop {
    /// A string.
    pub fn string() -> Prop {
        Prop { kind: Kind::String { min_len: None, max_len: None, one_of: None }, description: None }
    }
    /// One of these strings.
    pub fn one_of(values: &[&str]) -> Prop {
        Prop {
            kind: Kind::String { min_len: None, max_len: None, one_of: Some(values.iter().map(|v| v.to_string()).collect()) },
            description: None,
        }
    }
    /// A whole number.
    pub fn integer() -> Prop {
        Prop { kind: Kind::Integer { minimum: None, maximum: None }, description: None }
    }
    /// Any number.
    pub fn number() -> Prop {
        Prop { kind: Kind::Number { minimum: None, maximum: None }, description: None }
    }
    /// `true` or `false`.
    pub fn boolean() -> Prop {
        Prop { kind: Kind::Boolean, description: None }
    }
    /// Any JSON object; the tool checks its content itself.
    pub fn any_object() -> Prop {
        Prop { kind: Kind::Object(None), description: None }
    }
    /// An object held to `schema`.
    pub fn object(schema: Schema) -> Prop {
        Prop { kind: Kind::Object(Some(Box::new(schema))), description: None }
    }
    /// An array whose every element is `items`.
    pub fn array(items: Prop) -> Prop {
        Prop { kind: Kind::Array { items: Box::new(items), max_items: None }, description: None }
    }

    /// What the property means, for whoever builds the call.
    pub fn describe(mut self, text: impl Into<String>) -> Prop {
        self.description = Some(text.into());
        self
    }
    /// The shortest string, in characters (Unicode scalar values, as JSON Schema counts).
    pub fn min_len(mut self, n: u64) -> Prop {
        if let Kind::String { min_len, .. } = &mut self.kind {
            *min_len = Some(n);
        }
        self
    }
    /// The longest string, in characters (Unicode scalar values, as JSON Schema counts).
    pub fn max_len(mut self, n: u64) -> Prop {
        if let Kind::String { max_len, .. } = &mut self.kind {
            *max_len = Some(n);
        }
        self
    }
    /// The smallest integer.
    pub fn min(mut self, n: i64) -> Prop {
        match &mut self.kind {
            Kind::Integer { minimum, .. } => *minimum = Some(n),
            Kind::Number { minimum, .. } => *minimum = Some(n as f64),
            _ => {}
        }
        self
    }
    /// The largest integer.
    pub fn max(mut self, n: i64) -> Prop {
        match &mut self.kind {
            Kind::Integer { maximum, .. } => *maximum = Some(n),
            Kind::Number { maximum, .. } => *maximum = Some(n as f64),
            _ => {}
        }
        self
    }
    /// The most elements of an array.
    pub fn max_items(mut self, n: u64) -> Prop {
        if let Kind::Array { max_items, .. } = &mut self.kind {
            *max_items = Some(n);
        }
        self
    }

    fn to_json(&self) -> Value {
        let mut out = match &self.kind {
            Kind::String { min_len, max_len, one_of } => {
                let mut m = Map::new();
                m.insert("type".into(), json!("string"));
                if let Some(n) = min_len {
                    m.insert("minLength".into(), json!(n));
                }
                if let Some(n) = max_len {
                    m.insert("maxLength".into(), json!(n));
                }
                if let Some(values) = one_of {
                    m.insert("enum".into(), json!(values));
                }
                m
            }
            Kind::Integer { minimum, maximum } => {
                let mut m = Map::new();
                m.insert("type".into(), json!("integer"));
                if let Some(n) = minimum {
                    m.insert("minimum".into(), json!(n));
                }
                if let Some(n) = maximum {
                    m.insert("maximum".into(), json!(n));
                }
                m
            }
            Kind::Number { minimum, maximum } => {
                let mut m = Map::new();
                m.insert("type".into(), json!("number"));
                if let Some(n) = minimum {
                    m.insert("minimum".into(), json!(n));
                }
                if let Some(n) = maximum {
                    m.insert("maximum".into(), json!(n));
                }
                m
            }
            Kind::Boolean => {
                let mut m = Map::new();
                m.insert("type".into(), json!("boolean"));
                m
            }
            Kind::Object(None) => {
                let mut m = Map::new();
                m.insert("type".into(), json!("object"));
                m
            }
            Kind::Object(Some(schema)) => match schema.to_json() {
                Value::Object(m) => m,
                _ => unreachable!("a schema serializes to an object"),
            },
            Kind::Array { items, max_items } => {
                let mut m = Map::new();
                m.insert("type".into(), json!("array"));
                m.insert("items".into(), items.to_json());
                if let Some(n) = max_items {
                    m.insert("maxItems".into(), json!(n));
                }
                m
            }
        };
        if let Some(d) = &self.description {
            out.insert("description".into(), json!(d));
        }
        Value::Object(out)
    }

    fn check(&self, value: &Value, path: &str) -> Result<(), String> {
        match &self.kind {
            Kind::String { min_len, max_len, one_of } => {
                let s = value.as_str().ok_or_else(|| format!("`{path}` must be a string"))?;
                let chars = s.chars().count() as u64;
                if let Some(n) = min_len {
                    if chars < *n {
                        return Err(format!("`{path}` must have at least {n} characters"));
                    }
                }
                if let Some(n) = max_len {
                    if chars > *n {
                        return Err(format!("`{path}` must have at most {n} characters, it has {chars}"));
                    }
                }
                if let Some(values) = one_of {
                    if !values.iter().any(|v| v == s) {
                        return Err(format!("`{path}` must be one of {}", values.join(", ")));
                    }
                }
                Ok(())
            }
            Kind::Integer { minimum, maximum } => {
                // `as_i64` refuses 2^63 and above, `as_u64` takes them; both are whole numbers.
                let n: i128 = match (value.as_i64(), value.as_u64()) {
                    (Some(n), _) => n.into(),
                    (None, Some(n)) => n.into(),
                    _ => return Err(format!("`{path}` must be an integer")),
                };
                if let Some(m) = minimum {
                    if n < i128::from(*m) {
                        return Err(format!("`{path}` must be at least {m}"));
                    }
                }
                if let Some(m) = maximum {
                    if n > i128::from(*m) {
                        return Err(format!("`{path}` must be at most {m}"));
                    }
                }
                Ok(())
            }
            Kind::Number { minimum, maximum } => {
                let n = value.as_f64().ok_or_else(|| format!("`{path}` must be a number"))?;
                if minimum.is_some_and(|m| n < m) || maximum.is_some_and(|m| n > m) {
                    return Err(format!("`{path}` is out of range"));
                }
                Ok(())
            }
            Kind::Boolean => value.as_bool().map(|_| ()).ok_or_else(|| format!("`{path}` must be true or false")),
            Kind::Object(None) => value.as_object().map(|_| ()).ok_or_else(|| format!("`{path}` must be an object")),
            Kind::Object(Some(schema)) => schema.check_at(value, path),
            Kind::Array { items, max_items } => {
                let list = value.as_array().ok_or_else(|| format!("`{path}` must be an array"))?;
                if let Some(n) = max_items {
                    if list.len() as u64 > *n {
                        return Err(format!("`{path}` must have at most {n} elements"));
                    }
                }
                for (i, v) in list.iter().enumerate() {
                    items.check(v, &format!("{path}[{i}]"))?;
                }
                Ok(())
            }
        }
    }
}

/// The argument schema of a tool: an object with named properties, some of them required, and
/// nothing else (`additionalProperties: false`).
#[derive(Clone, Debug, PartialEq)]
pub struct Schema {
    properties: Vec<(String, Prop)>,
    required: Vec<String>,
    description: Option<String>,
}

impl Schema {
    /// A tool that takes no arguments: `{}` (or no `arguments` at all) and nothing else.
    pub fn empty() -> Schema {
        Schema { properties: Vec::new(), required: Vec::new(), description: None }
    }

    /// An object with these properties, of which `required` must be present.
    ///
    /// # Panics
    /// If a name in `required` is not one of `properties`, if a property is listed twice, or if
    /// a name is empty or too long: a schema written in code that is wrong that way is a bug,
    /// found the first time the tool is registered (and by its tests).
    pub fn object(properties: Vec<(&str, Prop)>, required: &[&str]) -> Schema {
        let schema = Schema {
            properties: properties.into_iter().map(|(n, p)| (n.to_string(), p)).collect(),
            required: required.iter().map(|r| r.to_string()).collect(),
            description: None,
        };
        if let Err(e) = schema.validate_shape() {
            panic!("invalid tool schema: {e}");
        }
        schema
    }

    /// A schema from JSON, e.g. a peer's `inputSchema`, held to the subset this module enforces.
    pub fn from_json(value: &Value) -> Result<Schema, String> {
        let size = serde_json::to_vec(value).map_err(|e| e.to_string())?.len();
        if size > MAX_SCHEMA_BYTES {
            return Err(format!("the schema has {size} bytes, more than {MAX_SCHEMA_BYTES}"));
        }
        let schema = parse_object(value, 0)?;
        schema.validate_shape()?;
        Ok(schema)
    }

    /// The JSON Schema `tools/list` advertises as `inputSchema`.
    pub fn to_json(&self) -> Value {
        let mut props = Map::new();
        for (name, prop) in &self.properties {
            props.insert(name.clone(), prop.to_json());
        }
        let mut out = Map::new();
        out.insert("type".into(), json!("object"));
        out.insert("properties".into(), Value::Object(props));
        if !self.required.is_empty() {
            out.insert("required".into(), json!(self.required));
        }
        out.insert("additionalProperties".into(), json!(false));
        if let Some(d) = &self.description {
            out.insert("description".into(), json!(d));
        }
        Value::Object(out)
    }

    /// The names of the properties, in the order they were declared.
    pub fn property_names(&self) -> impl Iterator<Item = &str> {
        self.properties.iter().map(|(n, _)| n.as_str())
    }

    /// Check a call's `arguments` against the schema. A missing `arguments` (JSON `null`) is
    /// the empty object, as MCP clients send it for a tool without parameters.
    pub fn check(&self, arguments: &Value) -> Result<(), String> {
        if arguments.is_null() {
            return self.check_at(&Value::Object(Map::new()), "arguments");
        }
        self.check_at(arguments, "arguments")
    }

    fn check_at(&self, value: &Value, path: &str) -> Result<(), String> {
        let obj = value.as_object().ok_or_else(|| format!("`{path}` must be an object"))?;
        for name in &self.required {
            if !obj.contains_key(name) {
                return Err(format!("`{}` is required", join(path, name)));
            }
        }
        for (key, v) in obj {
            match self.properties.iter().find(|(n, _)| n == key) {
                Some((_, prop)) => prop.check(v, &join(path, key))?,
                None => {
                    let known: Vec<&str> = self.property_names().collect();
                    return Err(if known.is_empty() {
                        format!("unexpected `{}`: this tool takes no arguments", join(path, key))
                    } else {
                        format!("unexpected `{}`: the arguments are {}", join(path, key), known.join(", "))
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_shape(&self) -> Result<(), String> {
        if self.properties.len() > MAX_SCHEMA_PROPERTIES {
            return Err(format!("more than {MAX_SCHEMA_PROPERTIES} properties"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for (name, _) in &self.properties {
            if name.is_empty() || name.len() > MAX_PROPERTY_NAME || name.chars().any(char::is_control) {
                return Err(format!("property name {name:?} is empty, too long or has control characters"));
            }
            if !seen.insert(name.as_str()) {
                return Err(format!("property `{name}` is declared twice"));
            }
        }
        for r in &self.required {
            if !seen.contains(r.as_str()) {
                return Err(format!("required `{r}` is not a declared property"));
            }
        }
        Ok(())
    }
}

fn join(path: &str, key: &str) -> String {
    if path == "arguments" {
        key.to_string()
    } else {
        format!("{path}.{key}")
    }
}

/// The keywords [`Schema::from_json`] accepts on an object schema. `$schema` and `title` are
/// annotations some generators add; they are read past and not kept.
const OBJECT_KEYS: &[&str] = &["type", "properties", "required", "additionalProperties", "description", "$schema", "title"];

fn parse_object(value: &Value, depth: usize) -> Result<Schema, String> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(format!("the schema nests deeper than {MAX_SCHEMA_DEPTH} levels"));
    }
    let obj = value.as_object().ok_or("a schema must be a JSON object")?;
    for key in obj.keys() {
        if !OBJECT_KEYS.contains(&key.as_str()) {
            return Err(format!("unsupported schema keyword `{key}`"));
        }
    }
    if obj.get("type").and_then(Value::as_str) != Some("object") {
        return Err("the schema must be of type object".into());
    }
    // An open object cannot be checked against anything: what it would admit is exactly what
    // the tool did not say. It is read as closed, and said so where it is advertised again.
    match obj.get("additionalProperties") {
        None | Some(Value::Bool(false)) => {}
        Some(_) => return Err("additionalProperties must be false or absent".into()),
    }
    let mut properties = Vec::new();
    if let Some(props) = obj.get("properties") {
        let props = props.as_object().ok_or("`properties` must be an object")?;
        if props.len() > MAX_SCHEMA_PROPERTIES {
            return Err(format!("more than {MAX_SCHEMA_PROPERTIES} properties"));
        }
        for (name, p) in props {
            properties.push((name.clone(), parse_prop(p, depth + 1).map_err(|e| format!("property `{name}`: {e}"))?));
        }
    }
    let mut required = Vec::new();
    if let Some(r) = obj.get("required") {
        for v in r.as_array().ok_or("`required` must be an array")? {
            required.push(v.as_str().ok_or("`required` must list strings")?.to_string());
        }
    }
    Ok(Schema { properties, required, description: description(obj)? })
}

fn description(obj: &Map<String, Value>) -> Result<Option<String>, String> {
    match obj.get("description") {
        None => Ok(None),
        Some(Value::String(s)) if s.len() <= MAX_DESCRIPTION => Ok(Some(s.clone())),
        Some(_) => Err(format!("`description` must be a string of at most {MAX_DESCRIPTION} bytes")),
    }
}

fn uint(obj: &Map<String, Value>, key: &str) -> Result<Option<u64>, String> {
    obj.get(key).map(|v| v.as_u64().ok_or(format!("`{key}` must be a non-negative integer"))).transpose()
}

fn int(obj: &Map<String, Value>, key: &str) -> Result<Option<i64>, String> {
    obj.get(key).map(|v| v.as_i64().ok_or(format!("`{key}` must be an integer"))).transpose()
}

fn parse_prop(value: &Value, depth: usize) -> Result<Prop, String> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(format!("the schema nests deeper than {MAX_SCHEMA_DEPTH} levels"));
    }
    let obj = value.as_object().ok_or("a property schema must be a JSON object")?;
    let ty = obj.get("type").and_then(Value::as_str).ok_or("a property needs a `type`")?;
    let allowed: &[&str] = match ty {
        "string" => &["type", "description", "minLength", "maxLength", "enum", "title"],
        "integer" | "number" => &["type", "description", "minimum", "maximum", "title"],
        "boolean" => &["type", "description", "title"],
        "array" => &["type", "description", "items", "maxItems", "title"],
        "object" => OBJECT_KEYS,
        other => return Err(format!("unsupported type `{other}`")),
    };
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unsupported keyword `{key}` for type {ty}"));
        }
    }
    let kind = match ty {
        "string" => {
            let one_of = match obj.get("enum") {
                None => None,
                Some(list) => {
                    let list = list.as_array().ok_or("`enum` must be an array")?;
                    if list.is_empty() || list.len() > MAX_ENUM_VALUES {
                        return Err(format!("`enum` must list 1 to {MAX_ENUM_VALUES} values"));
                    }
                    Some(list.iter().map(|v| v.as_str().map(str::to_string).ok_or("`enum` must list strings")).collect::<Result<_, _>>()?)
                }
            };
            Kind::String { min_len: uint(obj, "minLength")?, max_len: uint(obj, "maxLength")?, one_of }
        }
        "integer" => Kind::Integer { minimum: int(obj, "minimum")?, maximum: int(obj, "maximum")? },
        "number" => {
            let f = |key: &str| obj.get(key).map(|v| v.as_f64().ok_or(format!("`{key}` must be a number"))).transpose();
            Kind::Number { minimum: f("minimum")?, maximum: f("maximum")? }
        }
        "boolean" => Kind::Boolean,
        "array" => {
            let items = obj.get("items").ok_or("an array needs `items`")?;
            Kind::Array { items: Box::new(parse_prop(items, depth + 1)?), max_items: uint(obj, "maxItems")? }
        }
        _ => {
            // `{"type":"object"}` alone is "any object"; with properties it is checked.
            if obj.contains_key("properties") || obj.contains_key("required") {
                let schema = parse_object(value, depth + 1)?;
                schema.validate_shape()?;
                Kind::Object(Some(Box::new(schema)))
            } else {
                match obj.get("additionalProperties") {
                    None | Some(Value::Bool(false)) => Kind::Object(None),
                    Some(_) => return Err("additionalProperties must be false or absent".into()),
                }
            }
        }
    };
    Ok(Prop { kind, description: description(obj)? })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Schema {
        Schema::object(
            vec![
                ("text", Prop::string().max_len(5).describe("what to echo")),
                ("times", Prop::integer().min(1).max(3)),
                ("mode", Prop::one_of(&["loud", "quiet"])),
                ("tags", Prop::array(Prop::string()).max_items(2)),
            ],
            &["text"],
        )
    }

    #[test]
    fn the_advertised_schema_names_every_parameter_and_closes_the_object() {
        let s = sample().to_json();
        assert_eq!(s["type"], "object");
        assert_eq!(s["additionalProperties"], false);
        assert_eq!(s["required"], json!(["text"]));
        assert_eq!(s["properties"]["text"], json!({"type": "string", "maxLength": 5, "description": "what to echo"}));
        assert_eq!(s["properties"]["times"], json!({"type": "integer", "minimum": 1, "maximum": 3}));
        assert_eq!(s["properties"]["mode"]["enum"], json!(["loud", "quiet"]));
        assert_eq!(s["properties"]["tags"], json!({"type": "array", "items": {"type": "string"}, "maxItems": 2}));
        // An empty schema still advertises an object with no properties, never nothing.
        assert_eq!(Schema::empty().to_json(), json!({"type": "object", "properties": {}, "additionalProperties": false}));
    }

    #[test]
    fn every_advertised_keyword_is_enforced() {
        let s = sample();
        assert!(s.check(&json!({"text": "hi"})).is_ok());
        assert!(s.check(&json!({"text": "hi", "times": 3, "mode": "loud", "tags": ["a", "b"]})).is_ok());
        let refused = [
            (json!({}), "is required"),
            (json!({"text": 5}), "must be a string"),
            (json!({"text": "toolong"}), "at most 5 characters"),
            (json!({"text": "hi", "times": 0}), "at least 1"),
            (json!({"text": "hi", "times": 4}), "at most 3"),
            (json!({"text": "hi", "times": 1.5}), "integer"),
            (json!({"text": "hi", "mode": "shout"}), "one of"),
            (json!({"text": "hi", "tags": ["a", "b", "c"]}), "at most 2 elements"),
            (json!({"text": "hi", "tags": [1]}), "tags[0]"),
            (json!({"text": "hi", "other": 1}), "unexpected `other`"),
            (json!("text"), "must be an object"),
        ];
        for (args, want) in refused {
            let err = s.check(&args).expect_err(&format!("{args} must be refused"));
            assert!(err.contains(want), "{args}: {err} should say {want}");
        }
    }

    #[test]
    fn length_is_counted_in_characters_as_json_schema_does() {
        let s = Schema::object(vec![("t", Prop::string().max_len(2))], &[]);
        assert!(s.check(&json!({"t": "äö"})).is_ok(), "two characters, four bytes");
        assert!(s.check(&json!({"t": "äöü"})).is_err());
    }

    #[test]
    fn a_tool_without_arguments_takes_null_and_empty_and_nothing_else() {
        let s = Schema::empty();
        assert!(s.check(&Value::Null).is_ok());
        assert!(s.check(&json!({})).is_ok());
        assert!(s.check(&json!({"x": 1})).unwrap_err().contains("takes no arguments"));
    }

    #[test]
    fn a_schema_round_trips_through_its_own_json() {
        // Compared as JSON: a parsed schema lists its properties in the order the JSON object
        // holds them, which need not be the order they were declared in.
        let nested = Schema::object(vec![("bid", Prop::object(Schema::object(vec![("units", Prop::integer())], &["units"])))], &["bid"]);
        let any = Schema::object(vec![("bid", Prop::any_object())], &[]);
        for s in [sample(), nested, any] {
            assert_eq!(Schema::from_json(&s.to_json()).unwrap().to_json(), s.to_json());
        }
    }

    #[test]
    fn a_foreign_schema_outside_the_subset_is_refused_not_half_enforced() {
        let refused = [
            json!({"type": "object", "properties": {"x": {"type": "string", "pattern": "a+"}}}),
            json!({"type": "object", "additionalProperties": true}),
            json!({"type": "object", "properties": {"x": {"$ref": "#/defs/x"}}}),
            json!({"type": "object", "oneOf": []}),
            json!({"type": "string"}),
            json!({"type": "object", "required": ["missing"]}),
            json!({"type": "object", "properties": {"x": {"type": "null"}}}),
            json!({"type": "object", "properties": {"x": {"type": "string", "enum": [1]}}}),
        ];
        for schema in refused {
            assert!(Schema::from_json(&schema).is_err(), "{schema} must be refused");
        }
    }

    #[test]
    fn a_foreign_schema_is_bounded_in_depth_and_size() {
        let mut deep = json!({"type": "string"});
        for _ in 0..(MAX_SCHEMA_DEPTH + 2) {
            deep = json!({"type": "object", "properties": {"x": deep}});
        }
        assert!(Schema::from_json(&deep).unwrap_err().contains("deeper"));
        let mut props = Map::new();
        for i in 0..(MAX_SCHEMA_PROPERTIES + 1) {
            props.insert(format!("p{i}"), json!({"type": "boolean"}));
        }
        assert!(Schema::from_json(&json!({"type": "object", "properties": props})).is_err());
        let huge = "x".repeat(MAX_SCHEMA_BYTES);
        assert!(Schema::from_json(&json!({"type": "object", "description": huge})).unwrap_err().contains("bytes"));
    }

    #[test]
    #[should_panic(expected = "required `nope` is not a declared property")]
    fn a_wrong_schema_in_code_is_found_at_registration() {
        let _ = Schema::object(vec![("text", Prop::string())], &["nope"]);
    }

    #[test]
    fn integers_beyond_i64_are_still_integers() {
        let s = Schema::object(vec![("n", Prop::integer().min(0))], &[]);
        assert!(s.check(&json!({"n": u64::MAX})).is_ok());
        assert!(s.check(&json!({"n": -1})).is_err());
    }
}
