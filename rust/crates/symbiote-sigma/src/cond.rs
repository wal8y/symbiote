#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    Sel(usize),
    OneOf(Vec<usize>),
    AllOf(Vec<usize>),
    Const(bool),
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word(String),
    LParen,
    RParen,
    Pipe,
}

fn lex(text: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut Vec<Tok>| {
        if !word.is_empty() {
            out.push(Tok::Word(std::mem::take(word)));
        }
    };
    for c in text.chars() {
        match c {
            '(' => {
                flush(&mut word, &mut out);
                out.push(Tok::LParen);
            }
            ')' => {
                flush(&mut word, &mut out);
                out.push(Tok::RParen);
            }
            '|' => {
                flush(&mut word, &mut out);
                out.push(Tok::Pipe);
            }
            c if c.is_whitespace() => flush(&mut word, &mut out),
            c => word.push(c),
        }
    }
    flush(&mut word, &mut out);
    out
}

pub struct Parser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    names: &'a [String],
}

fn glob_match(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) if !prefix.contains('*') => name.starts_with(prefix),
        _ if pattern.contains('*') => {
            let parts: Vec<&str> = pattern.split('*').collect();
            let mut rest = name;
            for (i, part) in parts.iter().enumerate() {
                if i == 0 {
                    match rest.strip_prefix(part) {
                        Some(r) => rest = r,
                        None => return false,
                    }
                } else if i == parts.len() - 1 {
                    return part.is_empty() || rest.ends_with(part);
                } else {
                    match rest.find(part) {
                        Some(idx) => rest = &rest[idx + part.len()..],
                        None => return false,
                    }
                }
            }
            true
        }
        _ => pattern == name,
    }
}

impl<'a> Parser<'a> {
    pub fn parse(text: &str, names: &'a [String]) -> Result<Expr, String> {
        let toks = lex(text);
        if toks.contains(&Tok::Pipe) {
            return Err("aggregation expressions (| count() ...) are not supported".into());
        }
        if toks.iter().any(|t| matches!(t, Tok::Word(w) if w.eq_ignore_ascii_case("near"))) {
            return Err("the near operator is not supported".into());
        }
        if toks.is_empty() {
            return Err("condition is empty".into());
        }
        let mut p = Parser { toks, pos: 0, names };
        let expr = p.or()?;
        if p.pos < p.toks.len() {
            return Err(format!("unexpected {} in condition", p.describe()));
        }
        Ok(expr)
    }

    fn describe(&self) -> String {
        match self.toks.get(self.pos) {
            Some(Tok::Word(w)) => format!("'{w}'"),
            Some(Tok::LParen) => "'('".into(),
            Some(Tok::RParen) => "')'".into(),
            Some(Tok::Pipe) => "'|'".into(),
            None => "end of condition".into(),
        }
    }

    fn peek_word(&self, word: &str) -> bool {
        matches!(self.toks.get(self.pos), Some(Tok::Word(w)) if w.eq_ignore_ascii_case(word))
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut items = vec![self.and()?];
        while self.peek_word("or") {
            self.pos += 1;
            items.push(self.and()?);
        }
        Ok(if items.len() == 1 { items.remove(0) } else { Expr::Or(items) })
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut items = vec![self.not()?];
        while self.peek_word("and") {
            self.pos += 1;
            items.push(self.not()?);
        }
        Ok(if items.len() == 1 { items.remove(0) } else { Expr::And(items) })
    }

    fn not(&mut self) -> Result<Expr, String> {
        if self.peek_word("not") {
            self.pos += 1;
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.atom()
    }

    fn atom(&mut self) -> Result<Expr, String> {
        match self.toks.get(self.pos).cloned() {
            Some(Tok::LParen) => {
                self.pos += 1;
                let inner = self.or()?;
                if self.toks.get(self.pos) != Some(&Tok::RParen) {
                    return Err(format!("expected ')' but found {}", self.describe()));
                }
                self.pos += 1;
                Ok(inner)
            }
            Some(Tok::Word(w)) => {
                self.pos += 1;
                let quant = w.to_ascii_lowercase();
                if (quant == "all" || quant == "any" || quant.parse::<u32>().is_ok()) && self.peek_word("of") {
                    self.pos += 1;
                    let target = match self.toks.get(self.pos) {
                        Some(Tok::Word(t)) => t.clone(),
                        _ => return Err(format!("expected a selection pattern after '{w} of'")),
                    };
                    self.pos += 1;
                    let ids: Vec<usize> = if target == "them" {
                        (0..self.names.len()).filter(|&i| !self.names[i].starts_with('_')).collect()
                    } else {
                        (0..self.names.len()).filter(|&i| glob_match(&target, &self.names[i])).collect()
                    };
                    if ids.is_empty() {
                        return Err(format!("'{target}' does not match any selection"));
                    }
                    return match quant.as_str() {
                        "all" => Ok(Expr::AllOf(ids)),
                        "1" | "any" => Ok(Expr::OneOf(ids)),
                        n => Err(format!("'{n} of' is not supported, use '1 of' or 'all of'")),
                    };
                }
                if ["and", "or", "not", "of"].contains(&quant.as_str()) {
                    return Err(format!("unexpected '{w}' in condition"));
                }
                match self.names.iter().position(|n| *n == w) {
                    Some(i) => Ok(Expr::Sel(i)),
                    None => Err(format!("condition references unknown selection '{w}'")),
                }
            }
            _ => Err(format!("unexpected {} in condition", self.describe())),
        }
    }
}

pub fn eval(expr: &Expr, sel: &mut dyn FnMut(usize) -> bool) -> bool {
    match expr {
        Expr::And(items) => items.iter().all(|e| eval(e, sel)),
        Expr::Or(items) => items.iter().any(|e| eval(e, sel)),
        Expr::Not(inner) => !eval(inner, sel),
        Expr::Sel(i) => sel(*i),
        Expr::OneOf(ids) => ids.iter().any(|i| sel(*i)),
        Expr::AllOf(ids) => ids.iter().all(|i| sel(*i)),
        Expr::Const(b) => *b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names() -> Vec<String> {
        ["selection", "selection_a", "selection_b", "filter", "filter_main_x", "_helper"].iter().map(|s| s.to_string()).collect()
    }

    fn run(cond: &str, truth: &[bool]) -> bool {
        let n = names();
        let expr = Parser::parse(cond, &n).unwrap();
        eval(&expr, &mut |i| truth[i])
    }

    #[test]
    fn grammar_and_precedence() {
        let t = [true, false, true, false, false, true];
        assert!(run("selection", &t));
        assert!(!run("selection_a", &t));
        assert!(run("selection and not filter", &t));
        assert!(run("selection_a or selection_b and selection", &t));
        assert!(!run("(selection_a or selection_b) and filter", &t));
        assert!(run("not selection_a and not filter", &t));
        assert!(run("1 of selection_*", &t));
        assert!(!run("all of selection_*", &t));
        assert!(run("all of selection*", &[true, true, true, false, false, false]));
        assert!(!run("all of them", &t));
        assert!(run("all of them", &[true, true, true, true, true, false]));
        assert!(run("1 of them", &[false, false, false, false, true, false]));
        assert!(!run("1 of them", &[false, false, false, false, false, true]));
        assert!(run("selection and not 1 of filter_*", &t));
        assert!(run("selection AND NOT filter", &t));
    }

    #[test]
    fn errors() {
        let n = names();
        assert!(Parser::parse("selection | count() > 5", &n).unwrap_err().contains("aggregation"));
        assert!(Parser::parse("selection near filter", &n).unwrap_err().contains("near"));
        assert!(Parser::parse("missing", &n).unwrap_err().contains("unknown selection"));
        assert!(Parser::parse("(selection", &n).unwrap_err().contains("expected ')'"));
        assert!(Parser::parse("selection and", &n).is_err());
        assert!(Parser::parse("1 of nothing_*", &n).unwrap_err().contains("does not match"));
        assert!(Parser::parse("", &n).is_err());
    }
}
