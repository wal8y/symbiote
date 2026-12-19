use std::collections::HashMap;

use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::{Marker, TScalarStyle};

use crate::Diag;

const MAX_NODES: usize = 100_000;
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Seq(Vec<Node>),
    Map(Vec<(Node, Node)>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub value: Value,
    pub text: String,
    pub line: usize,
    pub col: usize,
}

impl Node {
    pub fn get(&self, key: &str) -> Option<&Node> {
        match &self.value {
            Value::Map(entries) => entries.iter().find(|(k, _)| k.text == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match &self.value {
            Value::Str(_) | Value::Int(_) | Value::Float(_) | Value::Bool(_) => Some(self.text.as_str()),
            _ => None,
        }
    }

    pub fn is_scalar(&self) -> bool {
        !matches!(self.value, Value::Seq(_) | Value::Map(_))
    }

    pub fn kind(&self) -> &'static str {
        match self.value {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Int(_) | Value::Float(_) => "number",
            Value::Str(_) => "string",
            Value::Seq(_) => "list",
            Value::Map(_) => "map",
        }
    }

    pub fn diag(&self, message: impl Into<String>) -> Diag {
        Diag { line: self.line, column: self.col, message: message.into() }
    }

    pub fn string_list(&self) -> Vec<String> {
        match &self.value {
            Value::Seq(items) => items.iter().filter_map(|n| n.as_str().map(str::to_string)).collect(),
            Value::Null => Vec::new(),
            _ => self.as_str().map(|s| vec![s.to_string()]).unwrap_or_default(),
        }
    }
}

enum Frame {
    Seq(Vec<Node>, usize, Marker),
    Map(Vec<(Node, Node)>, Option<Node>, usize, Marker),
}

#[derive(Default)]
struct Builder {
    docs: Vec<Node>,
    stack: Vec<Frame>,
    anchors: HashMap<usize, Node>,
    nodes: usize,
    error: Option<Diag>,
}

fn scalar(text: String, style: TScalarStyle, mark: Marker) -> Node {
    let value = if style != TScalarStyle::Plain {
        Value::Str(text.clone())
    } else {
        match text.as_str() {
            "" | "~" | "null" | "Null" | "NULL" => Value::Null,
            "true" | "True" | "TRUE" => Value::Bool(true),
            "false" | "False" | "FALSE" => Value::Bool(false),
            other => {
                if let Ok(n) = other.parse::<i64>() {
                    Value::Int(n)
                } else if other.chars().any(|c| c.is_ascii_digit()) && other.parse::<f64>().is_ok_and(f64::is_finite) {
                    Value::Float(other.parse::<f64>().unwrap_or(0.0))
                } else {
                    Value::Str(other.to_string())
                }
            }
        }
    };
    let text = if value == Value::Null { String::new() } else { text };
    Node { value, text, line: mark.line(), col: mark.col() + 1 }
}

impl Builder {
    fn fail(&mut self, mark: Marker, message: &str) {
        if self.error.is_none() {
            self.error = Some(Diag { line: mark.line(), column: mark.col() + 1, message: message.into() });
        }
    }

    fn count(&mut self, mark: Marker, n: usize) -> bool {
        self.nodes += n;
        if self.nodes > MAX_NODES {
            self.fail(mark, "document is too large");
            return false;
        }
        true
    }

    fn push(&mut self, node: Node, anchor: usize) {
        if anchor > 0 {
            self.anchors.insert(anchor, node.clone());
        }
        match self.stack.last_mut() {
            None => self.docs.push(node),
            Some(Frame::Seq(items, _, _)) => items.push(node),
            Some(Frame::Map(entries, key, _, _)) => match key.take() {
                None => *key = Some(node),
                Some(k) => entries.push((k, node)),
            },
        }
    }
}

fn size(node: &Node) -> usize {
    match &node.value {
        Value::Seq(items) => 1 + items.iter().map(size).sum::<usize>(),
        Value::Map(entries) => 1 + entries.iter().map(|(k, v)| size(k) + size(v)).sum::<usize>(),
        _ => 1,
    }
}

impl MarkedEventReceiver for Builder {
    fn on_event(&mut self, ev: Event, mark: Marker) {
        if self.error.is_some() {
            return;
        }
        match ev {
            Event::Scalar(text, style, anchor, _) => {
                if self.count(mark, 1) {
                    self.push(scalar(text, style, mark), anchor);
                }
            }
            Event::SequenceStart(anchor, _) => {
                if self.stack.len() >= MAX_DEPTH {
                    return self.fail(mark, "document is nested too deeply");
                }
                if self.count(mark, 1) {
                    self.stack.push(Frame::Seq(Vec::new(), anchor, mark));
                }
            }
            Event::MappingStart(anchor, _) => {
                if self.stack.len() >= MAX_DEPTH {
                    return self.fail(mark, "document is nested too deeply");
                }
                if self.count(mark, 1) {
                    self.stack.push(Frame::Map(Vec::new(), None, anchor, mark));
                }
            }
            Event::SequenceEnd => {
                if let Some(Frame::Seq(items, anchor, start)) = self.stack.pop() {
                    let node = Node { value: Value::Seq(items), text: String::new(), line: start.line(), col: start.col() + 1 };
                    self.push(node, anchor);
                }
            }
            Event::MappingEnd => {
                if let Some(Frame::Map(entries, _, anchor, start)) = self.stack.pop() {
                    let node = Node { value: Value::Map(entries), text: String::new(), line: start.line(), col: start.col() + 1 };
                    self.push(node, anchor);
                }
            }
            Event::Alias(id) => match self.anchors.get(&id).cloned() {
                Some(mut node) => {
                    if self.count(mark, size(&node)) {
                        node.line = mark.line();
                        node.col = mark.col() + 1;
                        self.push(node, 0);
                    }
                }
                None => self.fail(mark, "unknown alias"),
            },
            _ => {}
        }
    }
}

pub fn parse_docs(text: &str) -> Result<Vec<Node>, Diag> {
    if text.len() > 1024 * 1024 {
        return Err(Diag { line: 1, column: 1, message: "rule text is larger than 1 MiB".into() });
    }
    let mut builder = Builder::default();
    let mut parser = Parser::new_from_str(text);
    if let Err(err) = parser.load(&mut builder, true) {
        return Err(Diag { line: err.marker().line(), column: err.marker().col() + 1, message: format!("YAML syntax error: {}", err.info()) });
    }
    if let Some(err) = builder.error {
        return Err(err);
    }
    Ok(builder.docs.into_iter().filter(|d| d.value != Value::Null).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_and_types() {
        let docs = parse_docs("a: 1\nb:\n  - 'x'\n  - null\nc: &x {d: true}\ne: *x\n").unwrap();
        let doc = &docs[0];
        assert_eq!(doc.get("a").unwrap().value, Value::Int(1));
        let b = doc.get("b").unwrap();
        match &b.value {
            Value::Seq(items) => {
                assert_eq!(items[0].line, 3);
                assert_eq!(items[0].value, Value::Str("x".into()));
                assert_eq!(items[1].value, Value::Null);
            }
            _ => panic!("seq"),
        }
        assert_eq!(doc.get("e").unwrap().get("d").unwrap().value, Value::Bool(true));
        let err = parse_docs("a: [1,\nb: 2").unwrap_err();
        assert!(err.line >= 1 && err.message.contains("YAML"));
    }

    #[test]
    fn alias_bombs_are_bounded() {
        let mut text = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for i in 1..12 {
            let p = i - 1;
            text.push_str(&format!("a{i}: &a{i} [*a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}]\n"));
        }
        assert!(parse_docs(&text).unwrap_err().message.contains("too large"));
    }
}
