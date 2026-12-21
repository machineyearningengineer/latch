//! Publish standalone skill files and visible legacy TOML skills over MCP.
//! Requests select an already discovered URI, never a filesystem path.

use std::path::Path;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::rpc_error;
use crate::pipe::mcp::extensions::SkillEntry;

struct Skill {
    uri: String,
    frontmatter: Value,
    text: String,
}

impl Skill {
    fn parse(name: &str, text: String) -> Option<Self> {
        if text.len() > 16 * 1024 * 1024
            || name.len() > 64
            || name.split('-').any(|s| {
                s.is_empty()
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
        {
            return None;
        }
        let mut lines = text.lines();
        if lines.next()? != "---" {
            return None;
        }
        let mut header = String::new();
        loop {
            let line = lines.next()?;
            if line == "---" {
                break;
            }
            header.push_str(line);
            header.push('\n');
        }
        let frontmatter: Value = serde_yaml_ng::from_str(&header).ok()?;
        let description = frontmatter["description"].as_str()?;
        if frontmatter["name"] != name
            || description.trim().is_empty()
            || description.chars().count() > 1024
        {
            return None;
        }
        Some(Self {
            uri: format!("skill://{name}/SKILL.md"),
            frontmatter,
            text,
        })
    }

    fn legacy(entry: SkillEntry) -> Option<Self> {
        // Older display names can contain spaces. The stable ID identifies the skill.
        let header =
            serde_yaml_ng::to_string(&json!({"name":entry.id,"description":entry.description}))
                .ok()?;
        Self::parse(
            &entry.id,
            format!("---\n{header}---\n{}", entry.instructions),
        )
    }

    fn standalone(dir: std::fs::DirEntry) -> Option<Self> {
        if !dir.file_type().ok()?.is_dir() {
            return None;
        }
        // Never export arbitrary neighbours or follow links. A declared manifest
        // must be complete, so skip packages which require supporting files.
        let mut files = std::fs::read_dir(dir.path()).ok()?;
        let file = files.next()?.ok()?;
        if file.file_name() != "SKILL.md"
            || files.next().is_some()
            || !file.file_type().ok()?.is_file()
            || file.metadata().ok()?.len() > 16 * 1024 * 1024
        {
            return None;
        }
        Self::parse(
            dir.file_name().to_str()?,
            std::fs::read_to_string(file.path()).ok()?,
        )
    }

    fn entry(&self) -> Value {
        let digest = format!("sha256:{:x}", Sha256::digest(self.text.as_bytes()));
        json!({
            "uri": self.uri,
            "frontmatter": self.frontmatter,
            "resources": [{"uri": self.uri, "size": self.text.len(), "digest": digest}]
        })
    }

    fn resource(&self) -> Value {
        json!({
            "uri": self.uri,
            "name": self.frontmatter["name"],
            "mimeType": "text/markdown",
            "size": self.text.len()
        })
    }
}

pub(super) fn reply(
    id: &Value,
    method: &str,
    params: &Value,
    root: &Path,
    visible: Vec<SkillEntry>,
) -> Value {
    let mut skills: Vec<_> = visible.into_iter().filter_map(Skill::legacy).collect();
    if let Ok(entries) = std::fs::read_dir(root) {
        skills.extend(entries.flatten().filter_map(Skill::standalone));
    }
    skills.sort_by(|a, b| a.uri.cmp(&b.uri));
    // Reject ambiguous identifiers rather than pick a filesystem-dependent winner.
    let mut unique = skills
        .chunk_by(|a, b| a.uri == b.uri)
        .filter_map(|group| match group {
            [skill] => Some(skill),
            _ => None,
        });
    let result = match method {
        "skills/list" => {
            let entries = unique.map(Skill::entry).collect::<Vec<_>>();
            json!({"skills": entries, "ttlMs": 0, "cacheScope": "private"})
        }
        "resources/list" => {
            let entries = unique.map(Skill::resource).collect::<Vec<_>>();
            json!({"resources": entries, "ttlMs": 0, "cacheScope": "private"})
        }
        _ => {
            let Some(skill) = unique.find(|s| params["uri"] == s.uri) else {
                return rpc_error(id, -32602, "Unknown skill resource");
            };
            if method == "skills/get" {
                json!({"skill": skill.entry()})
            } else {
                json!({"contents": [{
                    "uri": skill.uri, "mimeType": "text/markdown", "text": skill.text
                }]})
            }
        }
    };
    json!({"jsonrpc":"2.0","id":id,"result":result})
}
