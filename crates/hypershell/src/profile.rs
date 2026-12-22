//! CLI-owned selection of one complete trusted policy.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};

use hypershell_core::policy::{
    v1::PATH_VARIABLES, CompileContext, JobRestrictions, PolicyCompiler, PolicyDeclaration,
    PolicyError, PolicySnapshot, DEFAULT_PROFILE,
};
use serde::Serialize;

#[cfg(target_os = "linux")]
pub const BUILTINS: &[(&str, &str)] = &[
    ("default", include_str!("../../../profiles/default.toml")),
    (
        DEFAULT_PROFILE,
        include_str!("../../../profiles/python-code.toml"),
    ),
    (
        "agent-base",
        include_str!("../../../profiles/agent-base.toml"),
    ),
    ("hermes", include_str!("../../../profiles/hermes.toml")),
    ("openclaw", include_str!("../../../profiles/openclaw.toml")),
    (
        "linux-network-proxy",
        include_str!("../../../profiles/linux-network-proxy.toml"),
    ),
    (
        "jiuwenswarm",
        include_str!("../../../profiles/jiuwenswarm.toml"),
    ),
];

#[cfg(windows)]
pub const BUILTINS: &[(&str, &str)] = &[
    ("default", WINDOWS_PROFILE),
    (DEFAULT_PROFILE, WINDOWS_PROFILE),
    (
        "windows-network-host",
        include_str!("../../../profiles/windows/network-host.toml"),
    ),
    (
        "windows-network-proxy",
        include_str!("../../../profiles/windows/network-proxy.toml"),
    ),
    (
        "windows-legacy",
        include_str!("../../../profiles/windows/legacy-tool-execution.toml"),
    ),
    (
        "windows-legacy-core",
        include_str!("../../../profiles/windows/legacy-agent-service.toml"),
    ),
];

#[cfg(windows)]
const WINDOWS_PROFILE: &str = include_str!("../../../profiles/windows/tool-execution.toml");

#[cfg(target_os = "macos")]
pub const BUILTINS: &[(&str, &str)] = &[
    (
        "default",
        include_str!("../../../profiles/macos/tool-execution.toml"),
    ),
    (
        DEFAULT_PROFILE,
        include_str!("../../../profiles/macos/tool-execution.toml"),
    ),
];

#[derive(Default)]
pub struct Options {
    pub workspace: Option<PathBuf>,
    pub restrictions: JobRestrictions,
    pub timeout_ms: Option<u64>,
    pub max_output_bytes: Option<u64>,
}

#[derive(Debug)]
pub enum Error {
    Rejected(String),
    Io(io::Error),
}

#[cfg(windows)]
impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Io(error) => error,
            Error::Rejected(message) => Self::new(io::ErrorKind::InvalidInput, message),
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<PolicyError> for Error {
    fn from(error: PolicyError) -> Self {
        if error.is_io() {
            Self::Io(io::Error::other(error))
        } else {
            Self::Rejected(error.to_string())
        }
    }
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
#[derive(Serialize)]
pub struct Entry {
    pub name: String,
    pub origin: &'static str,
    pub warnings: Vec<&'static str>,
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn warnings(name: &str) -> Vec<&'static str> {
    match name {
        "openclaw" => {
            vec!["Uncertified placeholder: Agent compatibility and private paths have not been measured."]
        }
        _ => vec![],
    }
}

fn user_directory() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|path| Path::new(path).is_absolute())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .map(|config| config.join("hypershell/profiles"))
}

fn is_explicit_path(selector: &OsStr) -> bool {
    let path = Path::new(selector);
    path.is_absolute()
        || path.components().count() > 1
        || path.extension() == Some(OsStr::new("toml"))
}

fn safe_name(selector: &OsStr) -> Result<&str, Error> {
    let name = selector
        .to_str()
        .ok_or_else(|| Error::Rejected("profile name must be valid UTF-8".into()))?;
    // Share the compiler's exact rules so `profile init` can never create a
    // name that compilation later rejects.
    hypershell_core::policy::validate_profile_name(name).map_err(Error::Rejected)?;
    Ok(name)
}

pub fn source(selector: &OsStr) -> Result<(String, String, &'static str), Error> {
    // The user registry wins over built-ins: `profile init NAME` personalizes
    // a template under its own name, and the caller selected that copy. The
    // built-in stays visible in `profile list` and in the audit's
    // document_hash of what actually ran.
    if is_explicit_path(selector) {
        let path = Path::new(selector);
        let source = std::fs::read_to_string(path)?;
        return Ok((path.display().to_string(), source, "explicit"));
    }
    let name = safe_name(selector)?;
    if let Some(directory) = user_directory() {
        let path = directory.join(format!("{name}.toml"));
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                // Names in the user registry cannot select project files via
                // symlinks. Only explicit caller-selected paths may do that.
                let root = std::fs::canonicalize(&directory)?;
                let resolved = std::fs::canonicalize(&path)?;
                if !resolved.starts_with(&root) {
                    return Err(Error::Rejected(
                        "user profile symlink escapes its registry".into(),
                    ));
                }
                return Ok((name.into(), std::fs::read_to_string(resolved)?, "user"));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    if let Some((name, source)) = BUILTINS.iter().find(|(name, _)| selector == *name) {
        return Ok(((*name).into(), (*source).into(), "builtin"));
    }
    Err(Error::Rejected(format!(
        "unknown profile {name:?}; choose a registered profile or an explicit path"
    )))
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn list() -> Result<Vec<Entry>, Error> {
    let mut entries = BTreeMap::new();
    for (name, _) in BUILTINS {
        entries.insert(
            (*name).to_owned(),
            Entry {
                name: (*name).to_owned(),
                origin: "builtin",
                warnings: warnings(name),
            },
        );
    }
    if let Some(directory) = user_directory() {
        let files = match std::fs::read_dir(directory) {
            Ok(files) => Some(files),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        if let Some(files) = files {
            for file in files {
                let file = file?;
                let path = file.path();
                if path.extension() != Some(OsStr::new("toml")) || !file.file_type()?.is_file() {
                    continue;
                }
                if let Some(name) = path.file_stem().and_then(OsStr::to_str) {
                    if safe_name(OsStr::new(name)).is_ok() {
                        entries.entry(name.to_owned()).or_insert_with(|| Entry {
                            name: name.into(),
                            origin: "user",
                            warnings: vec![],
                        });
                    }
                }
            }
        }
    }
    Ok(entries.into_values().collect())
}

pub fn setup(options: &Options) -> Result<(PolicyCompiler, CompileContext), Error> {
    let binding = |option: &Option<PathBuf>, name: &str| match option {
        Some(path) if path.is_absolute() => Ok(path.clone()),
        Some(_) => Err(Error::Rejected(format!("{name} requires an absolute path"))),
        None => Ok(PathBuf::new()),
    };
    let context = CompileContext {
        workspace: binding(&options.workspace, "--workspace")?,
        job_scratch: PathBuf::new(),
        // ${AGENT_ROOT} stays CLI-unsupplied: the SDK passes it through the
        // serve protocol, and CLI compilations fail closed on the binding.
        agent_root: PathBuf::new(),
        #[cfg(unix)]
        uid: unsafe { libc::geteuid() },
        #[cfg(windows)]
        uid: 0,
    };
    let mut compiler = PolicyCompiler::new(user_directory());
    for (name, source) in BUILTINS {
        compiler
            .register_builtin(name, source)
            .map_err(Error::from)?;
    }
    Ok((compiler, context))
}

pub fn load(selector: Option<&OsStr>, options: &Options) -> Result<PolicySnapshot, Error> {
    prepare(selector, options, false, None)
}

pub fn prepare(
    selector: Option<&OsStr>,
    options: &Options,
    register: bool,
    cwd: Option<&Path>,
) -> Result<PolicySnapshot, Error> {
    let (mut compiler, context) = setup(options)?;
    let selector = selector.unwrap_or_else(|| OsStr::new(DEFAULT_PROFILE));
    let (name, source, _) = source(selector)?;
    let declaration = PolicyDeclaration::parse(&source)?;
    let generation = if register {
        compiler.next_registration()?
    } else {
        0
    };
    compiler
        .prepare_with_cwd(
            &name,
            &declaration,
            &context,
            generation,
            &options.restrictions,
            cwd,
        )
        .map_err(Error::from)
}

/// Result of scaffolding a new editable user profile.
#[derive(Debug, Serialize)]
pub struct InitReport {
    pub profile: String,
    pub path: PathBuf,
    pub from: String,
    pub origin: &'static str,
    /// Absolute path bound to the source's ${WORKSPACE} placeholders, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<PathBuf>,
    /// Absolute path bound to the source's ${AGENT_ROOT} placeholders, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_root: Option<PathBuf>,
    /// Human-readable explanation of how the bindings (or their absence)
    /// were decided; one line each.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding_notes: Option<Vec<String>>,
    pub self_contained: bool,
}

/// True when `name` is a bundled built-in profile that cannot be shadowed.
pub fn is_builtin(name: &str) -> bool {
    BUILTINS.iter().any(|(builtin, _)| *builtin == name)
}

/// Scaffold `<user registry>/<name>.toml` from an existing profile so a user can
/// take a known-good baseline, change a few fields, and run it. The generated
/// file is a normal registry profile (selectable via `--profile <name>`).
///
/// The file is created with `O_EXCL`: an existing profile is never overwritten.
/// A user copy may shadow a built-in under its own name (the user registry
/// wins lookup); it must be copied from that same built-in.
pub fn init(
    name: &OsStr,
    from: Option<&OsStr>,
    workspace: Option<&OsStr>,
    agent_root: Option<&OsStr>,
) -> Result<InitReport, Error> {
    let name = safe_name(name)?.to_owned();
    // A user copy may shadow a built-in, but only with that built-in's own
    // content: `profile init hermes` personalizes the hermes template, while
    // `profile init python-code --from hermes` would silently redefine what
    // `--profile python-code` means and is refused.
    let default_selector = || {
        // `profile init NAME` with no --from personalizes NAME itself when
        // that name resolves (built-in or registry); otherwise scaffold from
        // the default profile.
        if source(OsStr::new(&name)).is_ok() {
            OsString::from(name.clone())
        } else {
            OsStr::new(DEFAULT_PROFILE).to_owned()
        }
    };
    let selector = from.map(OsString::from).unwrap_or_else(default_selector);
    if is_builtin(&name) && selector.as_os_str() != OsStr::new(&name) {
        return Err(Error::Rejected(format!(
            "profile {name:?} is a built-in name; copy it from itself to shadow it \
             (profile init {name} --from {name})"
        )));
    }
    let directory = user_directory().ok_or_else(|| {
        Error::Rejected(
            "cannot determine user config directory (set HOME or XDG_CONFIG_HOME)".into(),
        )
    })?;
    std::fs::create_dir_all(&directory)?;
    let target = directory.join(format!("{name}.toml"));

    let (from_name, source, origin) = source(&selector)?;
    let template = parse_template(&source)?;
    // Two bindings, two lives. ${WORKSPACE} is the task directory the payload
    // works in: it stays runtime-bound (the launch directory, or an explicit
    // --workspace) unless the user pins it to a literal at init. ${AGENT_ROOT}
    // is the agent's service tree (binary, venv, state): the CLI never binds
    // it at run time, so init materializes it — from --agent-root, or from
    // the template's metadata.agent_root convention when that directory
    // exists. Literal text in the generated file is the only thing the
    // sandbox ever enforces.
    let mut notes: Vec<String> = Vec::new();
    let workspace = match workspace {
        Some(path) => {
            let path = bind_absolute(path, "--workspace")?;
            notes.push(format!(
                "Bound ${{WORKSPACE}} placeholders to {}; the profile no longer takes a \
                 runtime workspace binding.",
                path.display()
            ));
            Some(path)
        }
        None => None,
    };
    let agent_root = match agent_root {
        Some(path) => {
            let path = bind_absolute(path, "--agent-root")?;
            notes.push(format!(
                "Bound ${{AGENT_ROOT}} placeholders to the --agent-root path {}.",
                path.display()
            ));
            Some(path)
        }
        None => match template_agent_root(&template) {
            Some(hint) => match expand_home(hint) {
                Some(path) if path.is_absolute() => {
                    if path.exists() {
                        notes.push(format!(
                            "Bound ${{AGENT_ROOT}} placeholders to the template agent_root \
                             {}; the copy keeps ${{WORKSPACE}} runtime-bound (the launch \
                             directory, or --workspace). Pass --agent-root to choose another \
                             root.",
                            path.display()
                        ));
                        Some(path)
                    } else {
                        notes.push(format!(
                            "Template agent_root {} does not exist; the copy keeps \
                             ${{AGENT_ROOT}} unbound. Pass --agent-root to bind it.",
                            path.display()
                        ));
                        None
                    }
                }
                _ => {
                    notes.push(format!(
                        "Ignoring template agent_root {hint:?}: expected a `~/`-prefixed \
                         absolute path."
                    ));
                    None
                }
            },
            None => None,
        },
    };
    let mut bindings = Vec::new();
    if let Some(path) = &workspace {
        bindings.push(("${WORKSPACE}", binding_text(path, "--workspace")?));
    }
    if let Some(path) = &agent_root {
        bindings.push(("${AGENT_ROOT}", binding_text(path, "--agent-root")?));
    }
    let source = bind_template(&template, &bindings)?;
    let (rendered, self_contained) = render_named_template(&source, &name)?;

    {
        use std::io::Write;
        // `create_new` is the single source of truth for overwrite safety and
        // also closes the TOCTOU window a separate existence check would open.
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(Error::Rejected(format!(
                    "{} already exists; refusing to overwrite an existing profile",
                    target.display()
                )))
            }
            Err(error) => return Err(error.into()),
        };
        file.write_all(rendered.as_bytes())?;
    }

    Ok(InitReport {
        profile: name,
        path: target,
        from: from_name,
        origin,
        workspace,
        agent_root,
        binding_notes: (!notes.is_empty()).then_some(notes),
        self_contained,
    })
}

/// Only environment values are expanded again at launch. Bind everything
/// outside their source spans as raw TOML, including comments and exec rules.
fn bind_template(
    template: &toml_edit::ImDocument<&str>,
    bindings: &[(&str, &str)],
) -> Result<String, Error> {
    if let Some(writes) = template
        .get("filesystem")
        .and_then(|fs| fs.get("read_write"))
        .and_then(|list| list.as_array())
    {
        if bindings.iter().any(|(key, value)| {
            *value == "/" && writes.iter().any(|path| path.as_str() == Some(*key))
        }) {
            return Err(Error::Rejected(
                "profile init cannot bind a writable placeholder to /".into(),
            ));
        }
    }
    let source = template.raw();
    let Some(env) = template
        .get("identity")
        .and_then(|identity| identity.get("environment"))
        .and_then(toml_edit::Item::as_table_like)
    else {
        return Ok(bind_placeholders(source, bindings));
    };
    let mut values = env
        .iter()
        .filter_map(|(_, value)| Some((value.span()?, value.as_str()?)))
        .filter(|(_, text)| bindings.iter().any(|(key, _)| text.contains(key)))
        .collect::<Vec<_>>();
    values.sort_unstable_by_key(|(span, _)| span.start);
    let mut rendered = String::with_capacity(source.len());
    let mut start = 0;
    for (span, text) in values {
        rendered.push_str(&bind_placeholders(&source[start..span.start], bindings));
        start = span.end;
        let bound = bind_environment(text, bindings)?;
        if bound == text {
            rendered.push_str(&source[span]);
        } else {
            write!(rendered, "\"{}\"", escape_string(&bound))
                .expect("writing to a String cannot fail");
        }
    }
    rendered.push_str(&bind_placeholders(&source[start..], bindings));
    Ok(rendered)
}

// Escape each complete literal run, including references formed at a path
// boundary. An unbound variable must remain active in the generated profile.
fn bind_environment(text: &str, bindings: &[(&str, &str)]) -> Result<String, Error> {
    let mut result = String::new();
    let mut literal = String::new();
    let mut start = 0;
    for (offset, _) in text.match_indices("${") {
        let Some((name, _)) = text[offset + 2..].split_once('}') else {
            break;
        };
        if !PATH_VARIABLES.contains(&name) {
            continue;
        }
        let prefix = &text[start..offset];
        start = offset + name.len() + 3;
        let token = &text[offset..start];
        if let Some(prefix) = prefix.strip_suffix('$') {
            literal.push_str(prefix);
            literal.push_str(token);
            continue;
        }
        literal.push_str(prefix);
        if let Some((_, path)) = bindings.iter().find(|(key, _)| *key == token) {
            literal.push_str(path);
        } else {
            if literal.ends_with('$') {
                return Err(Error::Rejected(format!(
                    "profile init cannot preserve a literal '$' immediately before deferred {token} in identity.environment"
                )));
            }
            result.push_str(&escape_environment_literal(std::mem::take(&mut literal)));
            result.push_str(token);
        }
    }
    literal.push_str(&text[start..]);
    result.push_str(&escape_environment_literal(literal));
    Ok(result)
}

fn escape_environment_literal(mut text: String) -> String {
    if text.contains("${") {
        for name in PATH_VARIABLES {
            let token = format!("${{{name}}}");
            text = text.replace(&token, &format!("${token}"));
        }
    }
    text
}

/// Substitute template placeholders in one scan.
///
/// A binding value is literal text, not another template. Replacing one
/// placeholder and then scanning the result for the other rewrites a path that
/// happens to contain the second placeholder's text. Selecting the earliest
/// match from the original remainder keeps inserted bytes out of the scan.
fn bind_placeholders(source: &str, bindings: &[(&str, &str)]) -> String {
    let mut rendered = String::with_capacity(source.len());
    let mut rest = source;
    loop {
        let next = bindings
            .iter()
            .filter_map(|(placeholder, value)| {
                rest.find(placeholder)
                    .map(|index| (index, *placeholder, *value))
            })
            .min_by_key(|(index, _, _)| *index);
        let Some((index, placeholder, value)) = next else {
            rendered.push_str(rest);
            break;
        };
        rendered.push_str(&rest[..index]);
        rendered.push_str(&escape_string(value));
        rest = &rest[index + placeholder.len()..];
    }
    rendered
}

fn bind_absolute(path: &OsStr, flag: &str) -> Result<std::path::PathBuf, Error> {
    let path = std::path::Path::new(path);
    if !path.is_absolute() {
        return Err(Error::Rejected(format!(
            "profile init {flag} requires an absolute path"
        )));
    }
    Ok(path.to_path_buf())
}

fn parse_template(source: &str) -> Result<toml_edit::ImDocument<&str>, Error> {
    toml_edit::ImDocument::parse(source)
        .map_err(|error| Error::Rejected(format!("cannot parse source profile TOML: {error}")))
}

fn template_agent_root(template: &toml_edit::Table) -> Option<&str> {
    template.get("metadata")?.get("agent_root")?.as_str()
}

/// Expand a leading `~` or `~/` against the invoking user's home.
fn expand_home(hint: &str) -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME")?;
    if hint == "~" {
        return Some(std::path::PathBuf::from(home));
    }
    let rest = hint.strip_prefix("~/")?;
    Some(std::path::PathBuf::from(home).join(rest))
}

fn binding_text<'a>(path: &'a Path, flag: &str) -> Result<&'a str, Error> {
    let text = path
        .to_str()
        .ok_or_else(|| Error::Rejected(format!("profile init {flag} requires a UTF-8 path")))?;
    if text.contains('\0') {
        return Err(Error::Rejected(format!(
            "profile init {flag} cannot contain NUL"
        )));
    }
    Ok(text)
}

fn escape_string(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\u{08}' => escaped.push_str("\\b"),
            '\t' => escaped.push_str("\\t"),
            '\n' => escaped.push_str("\\n"),
            '\u{0c}' => escaped.push_str("\\f"),
            '\r' => escaped.push_str("\\r"),
            character if character.is_control() => {
                write!(escaped, "\\u{:04X}", character as u32)
                    .expect("writing to a String cannot fail");
            }
            character => escaped.push(character),
        }
    }
    escaped
}

fn render_named_template(source: &str, name: &str) -> Result<(String, bool), Error> {
    PolicyDeclaration::parse(source)?;
    // Keep the template's comments and layout: parse into an editable document
    // and change only the metadata.name value node. A full parse/serialize
    // round-trip would silently drop every comment, including the documented
    // HERMES_HOME option and the agent-gateway warning in the header.
    let mut document = parse_template(source)?.into_mut();
    document["metadata"]["name"] = toml_edit::value(name);
    let mut rendered = document.to_string();
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    PolicyDeclaration::parse(&rendered)?;
    Ok((rendered, true))
}

#[cfg(test)]
mod tests {
    use super::{bind_placeholders, bind_template, parse_template};

    #[test]
    fn init_cannot_turn_workspace_into_root_access() {
        let template = parse_template(r#"filesystem.read_write = ["${WORKSPACE}"]"#).unwrap();
        assert!(bind_template(&template, &[("${WORKSPACE}", "/")]).is_err());
    }

    #[test]
    fn environment_binding_preserves_escapes_and_deferred_variables() {
        let template = parse_template(
            r#"identity.environment = { DIR = "${WORKSPACE}:$${WORKSPACE}:${AGENT_ROOT}" }"#,
        )
        .unwrap();
        let bindings = [("${WORKSPACE}", "/tmp/${SANDBOX_TMP}/${OTHER}")];
        assert_eq!(
            bind_template(&template, &bindings).unwrap(),
            r#"identity.environment = { DIR = "/tmp/$${SANDBOX_TMP}/${OTHER}:$${WORKSPACE}:${AGENT_ROOT}" }"#
        );
    }

    #[test]
    fn inserted_binding_text_is_not_scanned_for_another_placeholder() {
        let source = "workspace = \"${WORKSPACE}\"\nagent_root = \"${AGENT_ROOT}\"\n";
        let rendered = bind_placeholders(
            source,
            &[
                ("${WORKSPACE}", "/tmp/ws-${AGENT_ROOT}"),
                ("${AGENT_ROOT}", "/tmp/agent-root"),
            ],
        );
        assert_eq!(
            rendered,
            "workspace = \"/tmp/ws-${AGENT_ROOT}\"\nagent_root = \"/tmp/agent-root\"\n"
        );
    }
}
