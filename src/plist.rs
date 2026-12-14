// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The XML property lists of Core Storage.
//!
//! They are Apple's plist dialect with two changes: elements carry `ID`
//! attributes, and a `<reference IDREF="n"/>` stands for the element with that
//! `ID` (the empty hint of every user, for one). Only what the format uses is
//! read: `dict`, `array`, `string`, `integer` (decimal or `0x` hex), `data`
//! (base64), `true`, `false`, `real` and `date` (kept as text). The input is
//! hostile: depth, node count and string sizes are bounded and a reference
//! counts for every node it copies.

use base64::Engine as _;

use crate::damaged;
use atlas_fs_core::error::Result;

const STRUCTURE: &str = "Core Storage property list";
const MAX_DEPTH: usize = 24;
const MAX_NODES: usize = 20_000;
/// The most bytes of one `data` element after decoding.
const MAX_DATA: usize = 64 << 10;

/// A value of a property list.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Dict(Vec<(String, Value)>),
    Array(Vec<Value>),
    Str(String),
    Int(u64),
    Data(Vec<u8>),
    Bool(bool),
}

impl Value {
    /// The value of `key` when this is a dict.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Self::Dict(items) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            Self::Data(d) => Some(d),
            _ => None,
        }
    }

    /// Nodes in this value, itself included.
    fn weight(&self) -> usize {
        match self {
            Self::Dict(items) => items
                .iter()
                .fold(1usize, |n, (_, v)| n.saturating_add(v.weight())),
            Self::Array(items) => items
                .iter()
                .fold(1usize, |n, v| n.saturating_add(v.weight())),
            _ => 1,
        }
    }
}

/// An element being built.
struct Open {
    name: Tag,
    id: Option<u64>,
    /// The pending key of a dict, the items so far.
    key: Option<String>,
    dict: Vec<(String, Value)>,
    array: Vec<Value>,
    text: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tag {
    Dict,
    Array,
    Key,
    Str,
    Int,
    Data,
    Other,
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
    stack: Vec<Open>,
    /// `ID` attribute to value, for references.
    ids: Vec<(u64, Value)>,
    nodes: usize,
    root: Option<Value>,
}

/// Parses `bytes` (a plist, possibly padded with NULs) into its root value.
pub(crate) fn parse(bytes: &[u8]) -> Result<Value> {
    let mut p = Parser {
        bytes,
        at: 0,
        stack: Vec::new(),
        ids: Vec::new(),
        nodes: 0,
        root: None,
    };
    p.run()?;
    p.root.ok_or_else(|| damaged(STRUCTURE, "no root element"))
}

impl Parser<'_> {
    fn run(&mut self) -> Result<()> {
        while self.root.is_none() {
            if self.stack.is_empty() {
                self.skip_space();
            }
            if self.at >= self.bytes.len() {
                return Err(damaged(STRUCTURE, "ends inside an element"));
            }
            if self.peek() == Some(b'<') {
                self.tag()?;
            } else {
                self.text()?;
            }
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn skip_space(&mut self) {
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_whitespace() || b == 0)
        {
            self.at = self.at.saturating_add(1);
        }
    }

    /// Character data up to the next `<`.
    fn text(&mut self) -> Result<()> {
        let start = self.at;
        let rest = self.bytes.get(start..).unwrap_or_default();
        let len = rest.iter().position(|&b| b == b'<').unwrap_or(rest.len());
        self.at = start.saturating_add(len);
        let raw = rest.get(..len).unwrap_or_default();
        let Some(top) = self.stack.last_mut() else {
            return Ok(());
        };
        if matches!(top.name, Tag::Dict | Tag::Array | Tag::Other) {
            return Ok(());
        }
        let text = std::str::from_utf8(raw).map_err(|_| damaged(STRUCTURE, "text is not UTF-8"))?;
        if top.text.len().saturating_add(text.len()) > (MAX_DATA * 2) {
            return Err(damaged(STRUCTURE, "text too long"));
        }
        top.text.push_str(text);
        Ok(())
    }

    fn tag(&mut self) -> Result<()> {
        let rest = self.bytes.get(self.at..).unwrap_or_default();
        // Declarations, doctype and comments: skip to the closing `>`.
        if rest.get(1).is_some_and(|&b| b == b'?' || b == b'!') {
            let end = rest
                .iter()
                .position(|&b| b == b'>')
                .ok_or_else(|| damaged(STRUCTURE, "unterminated declaration"))?;
            self.at = self.at.saturating_add(end).saturating_add(1);
            return Ok(());
        }
        let end = rest
            .iter()
            .position(|&b| b == b'>')
            .ok_or_else(|| damaged(STRUCTURE, "unterminated tag"))?;
        let inner = rest.get(1..end).unwrap_or_default();
        self.at = self.at.saturating_add(end).saturating_add(1);
        let inner =
            std::str::from_utf8(inner).map_err(|_| damaged(STRUCTURE, "tag is not UTF-8"))?;
        if let Some(name) = inner.strip_prefix('/') {
            return self.close(name.trim());
        }
        let (inner, empty) = match inner.strip_suffix('/') {
            Some(i) => (i, true),
            None => (inner, false),
        };
        let inner = inner.trim();
        let (name, attrs) = inner.split_once(char::is_whitespace).unwrap_or((inner, ""));
        let id = attribute(attrs, "ID").and_then(|v| v.parse::<u64>().ok());
        if name == "reference" {
            let target = attribute(attrs, "IDREF").and_then(|v| v.parse::<u64>().ok());
            let value = self
                .ids
                .iter()
                .find(|(i, _)| Some(*i) == target)
                .map(|(_, v)| v.clone())
                .ok_or_else(|| damaged(STRUCTURE, "reference to an unknown ID"))?;
            self.count(value.weight())?;
            return self.finish(value, id);
        }
        let tag = match name {
            "dict" => Tag::Dict,
            "array" => Tag::Array,
            "key" => Tag::Key,
            "string" => Tag::Str,
            "integer" => Tag::Int,
            "data" => Tag::Data,
            "true" | "false" | "real" | "date" | "plist" => Tag::Other,
            _ => return Err(damaged(STRUCTURE, "unknown element")),
        };
        if self.stack.len() >= MAX_DEPTH {
            return Err(damaged(STRUCTURE, "nested too deeply"));
        }
        self.count(1)?;
        self.stack.push(Open {
            name: tag,
            id,
            key: None,
            dict: Vec::new(),
            array: Vec::new(),
            text: String::new(),
        });
        if name == "plist" {
            // The wrapper adds nothing: its one child is the root.
            self.stack.pop();
            return Ok(());
        }
        if empty || matches!(name, "true" | "false") {
            let bool_value = name == "true";
            let open = self
                .stack
                .pop()
                .ok_or_else(|| damaged(STRUCTURE, "internal"))?;
            let value = match open.name {
                Tag::Dict => Value::Dict(Vec::new()),
                Tag::Array => Value::Array(Vec::new()),
                Tag::Key => return self.set_key(String::new()),
                Tag::Str => Value::Str(String::new()),
                Tag::Int => Value::Int(0),
                Tag::Data => Value::Data(Vec::new()),
                Tag::Other => Value::Bool(bool_value),
            };
            return self.finish(value, open.id);
        }
        Ok(())
    }

    fn count(&mut self, n: usize) -> Result<()> {
        self.nodes = self.nodes.saturating_add(n);
        if self.nodes > MAX_NODES {
            return Err(damaged(STRUCTURE, "too many elements"));
        }
        Ok(())
    }

    fn close(&mut self, name: &str) -> Result<()> {
        if name == "plist" {
            return Ok(());
        }
        let open = self
            .stack
            .pop()
            .ok_or_else(|| damaged(STRUCTURE, "stray closing tag"))?;
        let expected = match open.name {
            Tag::Dict => "dict",
            Tag::Array => "array",
            Tag::Key => "key",
            Tag::Str => "string",
            Tag::Int => "integer",
            Tag::Data => "data",
            Tag::Other => name,
        };
        if name != expected {
            return Err(damaged(STRUCTURE, "mismatched closing tag"));
        }
        let text = unescape(&open.text);
        let value = match open.name {
            Tag::Dict if open.key.is_some() => {
                return Err(damaged(STRUCTURE, "key without a value"));
            }
            Tag::Dict => Value::Dict(open.dict),
            Tag::Array => Value::Array(open.array),
            Tag::Key => return self.set_key(text),
            Tag::Str => Value::Str(text),
            Tag::Int => Value::Int(parse_int(&text)?),
            Tag::Data => {
                let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                let data = base64::engine::general_purpose::STANDARD
                    .decode(clean.as_bytes())
                    .map_err(|_| damaged(STRUCTURE, "bad base64"))?;
                if data.len() > MAX_DATA {
                    return Err(damaged(STRUCTURE, "data too long"));
                }
                Value::Data(data)
            }
            Tag::Other => Value::Bool(name == "true"),
        };
        self.finish(value, open.id)
    }

    fn set_key(&mut self, key: String) -> Result<()> {
        match self.stack.last_mut() {
            Some(top) if top.name == Tag::Dict && top.key.is_none() => {
                top.key = Some(key);
                Ok(())
            }
            _ => Err(damaged(STRUCTURE, "key outside a dict")),
        }
    }

    /// Adds a finished value to its parent, or makes it the root.
    fn finish(&mut self, value: Value, id: Option<u64>) -> Result<()> {
        if let Some(id) = id {
            self.ids.push((id, value.clone()));
        }
        match self.stack.last_mut() {
            None => {
                self.root = Some(value);
            }
            Some(top) => match top.name {
                Tag::Dict => {
                    let key = top
                        .key
                        .take()
                        .ok_or_else(|| damaged(STRUCTURE, "value without a key"))?;
                    top.dict.push((key, value));
                }
                Tag::Array => top.array.push(value),
                _ => return Err(damaged(STRUCTURE, "element inside a leaf")),
            },
        }
        Ok(())
    }
}

/// The value of attribute `name` in `attrs` (`a="x" b='y'`).
fn attribute<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = attrs;
    while let Some((key, after)) = rest.split_once('=') {
        let key = key.trim();
        let after = after.trim_start();
        let quote = after.chars().next().filter(|c| *c == '"' || *c == '\'')?;
        let body = after.get(1..)?;
        let end = body.find(quote)?;
        if key == name {
            return body.get(..end);
        }
        rest = body.get(end.checked_add(1)?..)?;
    }
    None
}

fn parse_int(text: &str) -> Result<u64> {
    let t = text.trim();
    let parsed = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => t.parse::<u64>(),
    };
    parsed.map_err(|_| damaged(STRUCTURE, "bad integer"))
}

fn unescape(text: &str) -> String {
    if !text.contains('&') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('&') {
        out.push_str(rest.get(..i).unwrap_or_default());
        let after = rest.get(i..).unwrap_or_default();
        let Some(semi) = after.find(';').filter(|s| *s <= 10) else {
            out.push('&');
            rest = after.get(1..).unwrap_or_default();
            continue;
        };
        let entity = after.get(1..semi).unwrap_or_default();
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix('#')
                .and_then(|n| match n.strip_prefix(['x', 'X']) {
                    Some(h) => u32::from_str_radix(h, 16).ok(),
                    None => n.parse().ok(),
                })
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => out.push(c),
            None => out.push_str(after.get(..=semi).unwrap_or_default()),
        }
        rest = after.get(semi.saturating_add(1)..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

/// A UUID written as text (`1F01CA34-5F6C-4123-AC0C-B0A256889DB2`) as bytes.
pub(crate) fn uuid_bytes(text: &str) -> Option<[u8; 16]> {
    let hex: Vec<u8> = text.bytes().filter(|b| *b != b'-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (dst, pair) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        let s = std::str::from_utf8(pair).ok()?;
        *dst = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}
