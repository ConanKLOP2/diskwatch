//! MCP prompts (D130): ready questions a person can pick in a client (Claude Code lists them as
//! `/mcp__diskwatch__<name>`). A prompt is fixed text that tells the model which tools to call.
//! It never holds report data, so nothing here can bypass the privacy options the tools apply.

use crate::RpcError;
use serde_json::{json, Map, Value};

/// What every prompt ends with.
const RULES: &str = "Use only what the tools return; never invent processes, files, disks or \
numbers, and quote the numbers you rely on. Say what is uncertain or missing (for example when \
get_status says ETW is not available, or when file names are withheld on purpose: do not ask the \
user to share more than they chose). Write the answer in the language of this conversation.";

/// The longest disk number accepted (a disk is a small integer).
const MAX_DISK_DIGITS: usize = 3;

struct Prompt {
    name: &'static str,
    title: &'static str,
    description: &'static str,
    /// Takes the optional `disk` argument.
    disk: bool,
}

const PROMPTS: [Prompt; 3] = [
    Prompt {
        name: "why_is_my_disk_busy",
        title: "Why is my disk busy?",
        description: "Find out what is keeping the disks busy right now: which disk, which \
processes and files, and whether it is a problem.",
        disk: true,
    },
    Prompt {
        name: "explain_alerts",
        title: "Explain the current alerts",
        description: "Explain the long-term watchdog alerts (and the ones that cleared) in plain \
words, and what the user can do about each.",
        disk: false,
    },
    Prompt {
        name: "disk_health_check",
        title: "Check disk health and free space",
        description: "A short health check of every disk: free space, response time, queue and \
anything the anomaly rules found.",
        disk: false,
    },
];

/// The `prompts/list` entries.
pub(crate) fn definitions() -> Value {
    let list: Vec<Value> = PROMPTS
        .iter()
        .map(|p| {
            let arguments = if p.disk {
                json!([{
                    "name": "disk",
                    "description": "The disk number to look at (as in list_disks). Leave it \
                out to look at every disk.",
                    "required": false,
                }])
            } else {
                json!([])
            };
            json!({
                "name": p.name,
                "title": p.title,
                "description": p.description,
                "arguments": arguments,
            })
        })
        .collect();
    json!(list)
}

/// A disk number from the arguments: digits only, so that nothing but a number reaches the text.
fn disk_argument(args: &Map<String, Value>) -> Result<Option<u32>, RpcError> {
    for k in args.keys() {
        if k != "disk" {
            return Err(RpcError::invalid_params(format!("unknown argument: {k}")));
        }
    }
    let Some(v) = args.get("disk") else {
        return Ok(None);
    };
    let text = v
        .as_str()
        .ok_or_else(|| RpcError::invalid_params("disk must be a string"))?
        .trim();
    if text.is_empty() {
        return Ok(None);
    }
    if text.len() > MAX_DISK_DIGITS || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RpcError::invalid_params(
            "disk must be a disk number such as 0 or 1",
        ));
    }
    text.parse()
        .map(Some)
        .map_err(|_| RpcError::invalid_params("disk must be a disk number such as 0 or 1"))
}

fn body(name: &str, disk: Option<u32>) -> String {
    let steps = match name {
        "why_is_my_disk_busy" => {
            let scope = match disk {
                Some(d) => format!("Look at disk {d}."),
                None => "Look at every disk, then at the busiest one.".to_string(),
            };
            format!(
                "Find out why the disk is busy right now. {scope} Call get_status first, then \
list_disks (rates, response time, queue, active time), find_anomalies and get_alerts. For the \
busy disk call top_processes and top_files. Say plainly whether this is a problem, which \
process or service is behind it, and what the user can try."
            )
        }
        "explain_alerts" => "Explain the watchdog alerts. Call get_alerts. For each active alert \
say what it means in plain words, how long it has lasted, which process or service and disk are \
involved, whether the file may have changed between reads (`params.modified_between_reads`), and what \
the user can do (use its `suggestion`). Then say in a line what the alerts under `ended` were. \
If there are no alerts, say so, and check whether `watching` is false (the watchdog needs \
ETW and administrator rights)."
            .to_string(),
        _ => "Check the health of the disks. Call get_status, list_disks and find_anomalies. \
For each disk (and its drive letters) give free space, response time (latency_ms), queue and \
active time, and say whether each is fine, worth watching or a problem, with the number that \
shows it. Finish with the one or two things the user should do first, or say that nothing needs \
doing."
            .to_string(),
    };
    format!("{steps}\n\n{RULES}")
}

/// The `prompts/get` answer.
pub(crate) fn get(name: &str, args: &Map<String, Value>) -> Result<Value, RpcError> {
    let prompt = PROMPTS
        .iter()
        .find(|p| p.name == name)
        .ok_or_else(|| RpcError::invalid_params(format!("unknown prompt: {name}")))?;
    let disk = if prompt.disk {
        disk_argument(args)?
    } else if let Some(k) = args.keys().next() {
        return Err(RpcError::invalid_params(format!("unknown argument: {k}")));
    } else {
        None
    };
    Ok(json!({
        "description": prompt.description,
        "messages": [{
            "role": "user",
            "content": {"type": "text", "text": body(prompt.name, disk)},
        }],
    }))
}
