//! Wire framing for the local Legacy broker. A decoded request is only
//! intent: it is never authority to launch or to change ACLs.
use serde::{Deserialize, Serialize};
use std::io;

const MAGIC: &[u8; 8] = b"HSLIPC2\0";
const HEADER: usize = MAGIC.len() + 4;
pub(crate) const MAX_HEADER: usize = 4096;
const MAX_ARGS: usize = 256;
pub(crate) const MAX_INPUT: usize = 1024 * 1024;
pub(crate) const MAX_POLICY: usize = 256 * 1024;
pub(crate) const MAX_RESTRICTIONS: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Delivery {
    Capture,
    Replay,
    Forward,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunV2 {
    pub(crate) program: String,
    /// Original relative argv[0] for command rules; never used to locate the image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) submitted_program: Option<String>,
    pub(crate) args: Vec<String>,
    pub(crate) workspace: String,
    pub(crate) document_hash: String,
    pub(crate) stdin_length: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) interactive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) terminal_size: Option<[i16; 2]>,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) max_output_bytes: Option<u64>,
    #[serde(default)]
    pub(crate) max_memory_bytes: Option<u64>,
    #[serde(default)]
    pub(crate) max_cpu_percent: Option<u64>,
    #[serde(default)]
    pub(crate) max_processes: Option<u64>,
    pub(crate) policy_source_length: u32,
    pub(crate) restrictions_length: u32,
    pub(crate) agent_root: String,
    pub(crate) output: Delivery,
}

impl RunV2 {
    pub(crate) fn resources(
        &self,
    ) -> io::Result<hypershell_core::execution::ResolvedResourceLimits> {
        crate::job::resolve_limits(hypershell_core::execution::JobResourceLimits {
            max_memory_bytes: self.max_memory_bytes,
            max_cpu_percent: self.max_cpu_percent,
            max_processes: self.max_processes,
        })
        .map_err(|_| invalid("invalid Legacy resource limits"))
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn valid_abs_path(value: &str) -> bool {
    value.len() > 2
        && value.len() <= 2048
        && !value.contains('\0')
        && value.as_bytes()[1] == b':'
        && matches!(value.as_bytes()[2], b'\\' | b'/')
}

fn validate(intent: &RunV2) -> io::Result<()> {
    if let Some(name) = &intent.submitted_program {
        use std::path::{Component, Path};
        let relative = Path::new(name);
        // Joining ".\tool.exe" to a directory removes its leading CurDir component.
        let relative = relative.strip_prefix(".").unwrap_or(relative);
        let image = Path::new(&intent.program);
        if name.contains('\0')
            || relative.file_name().is_none()
            || !relative
                .components()
                .all(|c| matches!(c, Component::CurDir | Component::Normal(_)))
            || !(image.ends_with(relative)
                || (relative.extension().is_none()
                    && image.ends_with(relative.with_extension("exe"))))
        {
            return Err(invalid(
                "Legacy command name does not match the resolved image",
            ));
        }
    }
    if intent.args.len() > MAX_ARGS
        || intent.args.iter().any(|arg| arg.contains('\0'))
        || intent
            .args
            .iter()
            .map(|arg| arg.encode_utf16().count() + 1)
            .sum::<usize>()
            > 16_384
    {
        return Err(invalid("Legacy argument limits exceeded"));
    }
    intent.resources()?;
    if !valid_abs_path(&intent.program)
        || !valid_abs_path(&intent.workspace)
        || (intent.interactive && (intent.stdin_length != 0 || intent.output != Delivery::Replay))
        || intent.terminal_size.is_some_and(|size| {
            !intent.interactive || !crate::terminal::valid_size(size)
        })
        || intent.stdin_length as usize > MAX_INPUT
        || intent.timeout_ms == Some(0)
        || intent.max_output_bytes == Some(0)
        || (!intent.interactive
            && intent.output != Delivery::Forward
            && intent.max_output_bytes.is_none())
        || !valid_hash(&intent.document_hash)
        || intent.policy_source_length == 0
        || intent.policy_source_length as usize > MAX_POLICY
        || intent.restrictions_length == 0
        || intent.restrictions_length as usize > MAX_RESTRICTIONS
        || (!intent.agent_root.is_empty() && !valid_abs_path(&intent.agent_root))
    {
        return Err(invalid("invalid Legacy run fields"));
    }
    Ok(())
}

pub(crate) fn decode_run(message: &[u8]) -> io::Result<RunV2> {
    if !(HEADER..=MAX_HEADER).contains(&message.len()) || !message.starts_with(MAGIC) {
        return Err(invalid("invalid Legacy request frame"));
    }
    let declared = u32::from_le_bytes(message[HEADER - 4..HEADER].try_into().unwrap()) as usize;
    if declared != message.len() - HEADER {
        return Err(invalid("Legacy request payload length mismatch"));
    }
    let value = serde_json::from_slice(&message[HEADER..])
        .map_err(|_| invalid("invalid Legacy run fields"))?;
    validate(&value)?;
    Ok(value)
}

pub(crate) fn encode(intent: &RunV2) -> io::Result<Vec<u8>> {
    validate(intent)?;
    let payload =
        serde_json::to_vec(intent).map_err(|_| invalid("cannot encode Legacy run fields"))?;
    if HEADER + payload.len() > MAX_HEADER {
        return Err(invalid("Legacy run header is too large"));
    }
    let mut message = Vec::with_capacity(HEADER + payload.len());
    message.extend_from_slice(MAGIC);
    message.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    message.extend_from_slice(&payload);
    Ok(message)
}

#[cfg(test)]
pub(crate) fn test_request() -> RunV2 {
    RunV2 {
        program: r"C:\fixture\payload.exe".into(),
        submitted_program: None,
        args: vec![
            "".into(),
            "有空格 的字符串".into(),
            "literal \"quoted\"".into(),
        ],
        workspace: r"C:\fixture\work".into(),
        document_hash: "48".repeat(32),
        stdin_length: 0,
        interactive: false,
        terminal_size: None,
        timeout_ms: None,
        max_output_bytes: None,
        max_memory_bytes: None,
        max_cpu_percent: None,
        max_processes: None,
        policy_source_length: 12,
        restrictions_length: 2,
        agent_root: String::new(),
        output: Delivery::Forward,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(payload: &str) -> Vec<u8> {
        let mut buf = Vec::from(MAGIC.as_slice());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(payload.as_bytes());
        buf
    }

    #[test]
    fn broker_defaults_and_rejections() {
        let mut wire = serde_json::to_value(test_request()).unwrap();
        for field in ["max_memory_bytes", "max_cpu_percent", "max_processes"] {
            wire.as_object_mut().unwrap().remove(field);
        }
        let decoded = decode_run(&frame(&wire.to_string())).unwrap();
        let limits = decoded.resources().unwrap();
        assert_eq!(limits.max_memory_bytes, 2 << 30);
        assert_eq!(limits.max_cpu_percent, 50);
        assert_eq!(limits.max_processes, 128);
        for (key, value) in [
            ("max_memory_bytes", 0),
            ("max_memory_bytes", 1),
            ("max_cpu_percent", 0),
            ("max_cpu_percent", 101),
            ("max_processes", 0),
            ("max_processes", u32::MAX),
        ] {
            let mut invalid = wire.clone();
            invalid[key] = value.into();
            assert!(decode_run(&frame(&invalid.to_string())).is_err());
        }
    }

    #[test]
    fn preserves_argument_boundaries_and_unicode() {
        let value = test_request();
        assert_eq!(decode_run(&encode(&value).unwrap()).unwrap(), value);
    }

    #[test]
    fn original_command_must_correspond_to_the_resolved_image() {
        for (name, valid) in [
            ("payload", true),
            ("payload.exe", true),
            (r".\payload.exe", true),
            (r"fixture\payload.exe", true),
            ("other.exe", false),
            ("payload.txt", false),
            (r"..\payload.exe", false),
            (r"D:\payload.exe", false),
        ] {
            let request = RunV2 {
                submitted_program: Some(name.into()),
                ..test_request()
            };
            assert_eq!(encode(&request).is_ok(), valid, "{name}");
        }
    }

    #[test]
    fn only_forward_and_interactive_can_omit_a_finite_budget() {
        for output in [Delivery::Capture, Delivery::Replay, Delivery::Forward] {
            let mut value = RunV2 {
                output,
                ..test_request()
            };
            assert_eq!(encode(&value).is_ok(), output == Delivery::Forward);
            value.max_output_bytes = Some(0);
            assert!(encode(&value).is_err());
            value.max_output_bytes = Some(128);
            assert_eq!(decode_run(&encode(&value).unwrap()).unwrap(), value);
            value.interactive = true;
            value.max_output_bytes = None;
            assert_eq!(encode(&value).is_ok(), output == Delivery::Replay);
        }
    }

    #[test]
    fn interactive_request_cannot_carry_finite_stdin() {
        let mut request = test_request();
        request.output = Delivery::Replay;
        request.max_output_bytes = Some(4096);
        request.interactive = true;
        assert_eq!(decode_run(&encode(&request).unwrap()).unwrap(), request);
        request.stdin_length = 1;
        assert!(encode(&request).is_err());
        request.stdin_length = 0;
        request.output = Delivery::Forward;
        assert!(encode(&request).is_err());
    }

    #[test]
    fn initial_terminal_size_is_optional_and_bounded() {
        let mut request = test_request();
        request.max_output_bytes = Some(4096);
        request.output = Delivery::Replay;
        request.terminal_size = Some([110, 34]);
        assert!(encode(&request).is_err());

        request.interactive = true;
        assert_eq!(decode_run(&encode(&request).unwrap()).unwrap(), request);
        for size in [[0, 24], [80, -1], [i16::MAX, i16::MAX]] {
            request.terminal_size = Some(size);
            assert!(encode(&request).is_err());
        }
    }

    #[test]
    fn trial_timeout_is_optional_and_positive() {
        let mut request = test_request();
        for timeout in [None, Some(1), Some(900_000)] {
            request.timeout_ms = timeout;
            assert_eq!(decode_run(&encode(&request).unwrap()).unwrap(), request);
        }
        request.timeout_ms = Some(0);
        assert!(encode(&request).is_err());
    }

    #[test]
    fn rejects_malformed_truncated_and_oversized_frames() {
        let buf = encode(&test_request()).unwrap();
        assert!(decode_run(&buf[..buf.len() - 1]).is_err());
        let mut long = buf.clone();
        long.push(b' ');
        assert!(decode_run(&long).is_err());
        assert!(decode_run(&vec![0; MAX_HEADER + 1]).is_err());
        let mut oversized = test_request();
        oversized.args = vec!["a".repeat(4000)];
        assert!(encode(&oversized).is_err());
        let mut request = test_request();
        request.restrictions_length = 0;
        assert!(encode(&request).is_err());
    }

    #[test]
    fn refuses_sender_chosen_authority_and_unknown_fields() {
        let valid = serde_json::to_string(&test_request()).unwrap();
        for field in [
            r#""account":"Other""#,
            r#""cwd":"C:\\work""#,
            r#""environment":{"PATH":"C:\\bad"}"#,
            r#""network":"unrestricted""#,
        ] {
            let input = format!("{},{}{}", valid.strip_suffix('}').unwrap(), field, "}");
            assert!(decode_run(&frame(&input)).is_err());
        }
    }

    #[test]
    fn refuses_relative_paths_and_invalid_arguments() {
        assert!(encode(&RunV2 {
            program: "payload.exe".into(),
            ..test_request()
        })
        .is_err());
        for args in [
            vec!["\0".into()],
            vec!["".into(); MAX_ARGS + 1],
            vec!["a".repeat(16_384)],
        ] {
            assert!(encode(&RunV2 {
                args,
                ..test_request()
            })
            .is_err());
        }
    }
}
