//! Deterministic grouping of `MCP` tools into `read`, `change`, and `delete` permission groups.
//!
//! Classification combines two signals and always keeps the more cautious one:
//!
//! 1. `annotations` hints (`readOnlyHint`, `destructiveHint`) when the server sends them.
//! 2. Verb tokens in the tool name (`list_issues`, `createIssue`, `delete-repo`).
//!
//! Annotations come from the server and are only hints, so a tool that claims
//! `readOnlyHint: true` but is named `delete_project` still lands in `delete`. A tool
//! with neither a hint nor a recognizable verb lands in `change`.
//!
//! **Invariant:** every mutating group (`change`, `delete`) defaults to
//! [`ActionPolicyDefault::Ask`]; only `read` defaults to [`ActionPolicyDefault::Allow`].

use opensecond_connector_core::{ActionGroupSpec, ActionPolicyDefault};
use serde::{Deserialize, Serialize};

use crate::protocol::McpToolDefinition;

/// Permission group of one `MCP` tool, ordered from least to most cautious.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpToolKind {
    /// Does not change upstream state.
    Read,
    /// Creates or updates upstream state.
    Change,
    /// Deletes or irreversibly destroys upstream state.
    Delete,
}

impl McpToolKind {
    /// Stable group identifier (`"read"`, `"change"`, `"delete"`).
    pub const fn id(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Change => "change",
            Self::Delete => "delete",
        }
    }

    /// Short human title for the group.
    pub const fn title(self) -> &'static str {
        match self {
            Self::Read => "Read",
            Self::Change => "Make changes",
            Self::Delete => "Delete",
        }
    }

    /// One-sentence description of the group.
    pub const fn description(self) -> &'static str {
        match self {
            Self::Read => "Look up and list information without changing anything.",
            Self::Change => "Create, update, send, or otherwise change things.",
            Self::Delete => "Delete or permanently remove things.",
        }
    }

    /// Whether tools in this group change upstream state.
    pub const fn is_mutating(self) -> bool {
        !matches!(self, Self::Read)
    }

    /// Whether tools in this group are tagged destructive.
    pub const fn is_destructive(self) -> bool {
        matches!(self, Self::Delete)
    }

    /// Default permission policy: `Allow` for `read`, `Ask` for anything mutating.
    pub const fn default_policy(self) -> ActionPolicyDefault {
        if self.is_mutating() {
            ActionPolicyDefault::Ask
        } else {
            ActionPolicyDefault::Allow
        }
    }

    /// Converts this group into a manifest [`ActionGroupSpec`].
    pub fn action_group_spec(self) -> ActionGroupSpec {
        ActionGroupSpec {
            id: self.id().to_owned(),
            title: self.title().to_owned(),
            description: self.description().to_owned(),
            default_policy: self.default_policy(),
            mutating: self.is_mutating(),
        }
    }
}

/// A non-empty group of classified tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolGroup {
    /// Group kind.
    pub kind: McpToolKind,
    /// Stable group identifier (`"read"`, `"change"`, `"delete"`).
    pub id: String,
    /// Short human title.
    pub title: String,
    /// Default permission policy (`Ask` for every mutating group).
    pub default_policy: ActionPolicyDefault,
    /// Whether tools in this group change upstream state.
    pub mutating: bool,
    /// Whether tools in this group are tagged destructive.
    pub destructive: bool,
    /// Tool names in this group, sorted ascending.
    pub tools: Vec<String>,
}

const READ_VERBS: &[&str] = &[
    "browse",
    "check",
    "count",
    "describe",
    "diff",
    "download",
    "explain",
    "fetch",
    "find",
    "get",
    "info",
    "inspect",
    "list",
    "lookup",
    "preview",
    "query",
    "read",
    "retrieve",
    "search",
    "show",
    "status",
    "summarize",
    "validate",
    "view",
    "whoami",
];

const CHANGE_VERBS: &[&str] = &[
    "add",
    "append",
    "apply",
    "approve",
    "archive",
    "assign",
    "cancel",
    "close",
    "comment",
    "commit",
    "complete",
    "configure",
    "create",
    "deploy",
    "disable",
    "draft",
    "edit",
    "enable",
    "exec",
    "execute",
    "fork",
    "forward",
    "import",
    "insert",
    "install",
    "invite",
    "invoke",
    "label",
    "lock",
    "mark",
    "merge",
    "modify",
    "move",
    "mute",
    "patch",
    "pin",
    "post",
    "publish",
    "push",
    "put",
    "react",
    "reject",
    "rename",
    "reopen",
    "reply",
    "reset",
    "resolve",
    "restore",
    "run",
    "save",
    "schedule",
    "send",
    "set",
    "share",
    "star",
    "start",
    "stop",
    "submit",
    "sync",
    "tag",
    "transfer",
    "trigger",
    "unarchive",
    "unassign",
    "unlock",
    "unpin",
    "update",
    "upload",
    "upsert",
    "write",
];

const DELETE_VERBS: &[&str] = &[
    "clear",
    "del",
    "delete",
    "destroy",
    "drop",
    "erase",
    "kill",
    "purge",
    "remove",
    "revoke",
    "rm",
    "terminate",
    "trash",
    "truncate",
    "uninstall",
    "unlink",
    "wipe",
];

/// Splits a tool name into lowercase tokens on separators and `camelCase` boundaries.
fn name_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut prev_lower_or_digit = false;
    for ch in name.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            prev_lower_or_digit = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower_or_digit && !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
        prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn kind_from_name(name: &str) -> Option<McpToolKind> {
    let tokens = name_tokens(name);
    let has = |verbs: &[&str]| tokens.iter().any(|t| verbs.contains(&t.as_str()));
    if has(DELETE_VERBS) {
        Some(McpToolKind::Delete)
    } else if has(CHANGE_VERBS) {
        Some(McpToolKind::Change)
    } else if has(READ_VERBS) {
        Some(McpToolKind::Read)
    } else {
        None
    }
}

fn kind_from_annotations(tool: &McpToolDefinition) -> Option<McpToolKind> {
    let ann = tool.annotations.as_ref()?;
    if ann.read_only_hint == Some(true) {
        return Some(McpToolKind::Read);
    }
    match ann.destructive_hint {
        Some(true) => Some(McpToolKind::Delete),
        Some(false) => Some(McpToolKind::Change),
        None if ann.read_only_hint == Some(false) => Some(McpToolKind::Change),
        None => None,
    }
}

/// Classifies one tool, keeping the more cautious of the annotation and name signals.
///
/// Tools with neither signal default to [`McpToolKind::Change`].
pub fn classify_tool(tool: &McpToolDefinition) -> McpToolKind {
    match (kind_from_annotations(tool), kind_from_name(&tool.name)) {
        (Some(a), Some(b)) => a.max(b),
        (Some(k), None) | (None, Some(k)) => k,
        (None, None) => McpToolKind::Change,
    }
}

/// Groups tools into `read`, `change`, and `delete` (in that order), omitting empty groups.
pub fn classify_tools(tools: &[McpToolDefinition]) -> Vec<McpToolGroup> {
    let mut buckets: [Vec<String>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for tool in tools {
        let idx = match classify_tool(tool) {
            McpToolKind::Read => 0,
            McpToolKind::Change => 1,
            McpToolKind::Delete => 2,
        };
        buckets[idx].push(tool.name.clone());
    }
    [McpToolKind::Read, McpToolKind::Change, McpToolKind::Delete]
        .into_iter()
        .zip(buckets)
        .filter(|(_, names)| !names.is_empty())
        .map(|(kind, mut names)| {
            names.sort();
            names.dedup();
            McpToolGroup {
                kind,
                id: kind.id().to_owned(),
                title: kind.title().to_owned(),
                default_policy: kind.default_policy(),
                mutating: kind.is_mutating(),
                destructive: kind.is_destructive(),
                tools: names,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizes_snake_kebab_and_camel_case() {
        assert_eq!(name_tokens("list_issues"), vec!["list", "issues"]);
        assert_eq!(name_tokens("createIssue"), vec!["create", "issue"]);
        assert_eq!(name_tokens("delete-repo.v2"), vec!["delete", "repo", "v2"]);
        assert_eq!(name_tokens("getURLStatus"), vec!["get", "urlstatus"]);
    }
}
