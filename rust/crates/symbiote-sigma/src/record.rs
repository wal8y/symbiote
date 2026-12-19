use crate::logsource::Source;

const FIELD_CAP: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct Record {
    pub source: Source,
    raw: Vec<Option<String>>,
    lower: Vec<Option<String>>,
    text: Option<String>,
    text_lower: String,
}

fn cap(mut value: String) -> String {
    if value.len() > FIELD_CAP {
        let mut end = FIELD_CAP;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        value.truncate(end);
    }
    value
}

impl Record {
    pub fn new(source: Source) -> Self {
        let n = source.fields().len();
        Record { source, raw: vec![None; n], lower: vec![None; n], text: None, text_lower: String::new() }
    }

    pub fn set(&mut self, slot: usize, value: impl Into<String>) {
        if slot < self.raw.len() {
            let value = cap(value.into());
            self.lower[slot] = Some(value.to_lowercase());
            self.raw[slot] = Some(value);
        }
    }

    pub fn set_opt(&mut self, slot: usize, value: Option<impl Into<String>>) {
        if let Some(v) = value {
            self.set(slot, v);
        }
    }

    pub fn set_named(&mut self, name: &str, value: impl Into<String>) -> bool {
        match self.source.slot(name) {
            Some((slot, _)) => {
                self.set(slot, value);
                true
            }
            None => false,
        }
    }

    pub fn set_text(&mut self, text: impl Into<String>) {
        let text = cap(text.into());
        self.text_lower = text.to_lowercase();
        self.text = Some(text);
    }

    pub fn get(&self, slot: usize) -> Option<&str> {
        self.raw.get(slot).and_then(|v| v.as_deref())
    }

    pub fn get_lower(&self, slot: usize) -> Option<&str> {
        self.lower.get(slot).and_then(|v| v.as_deref())
    }

    pub fn text(&self) -> &str {
        self.text.as_deref().unwrap_or("")
    }

    pub fn text_lower(&self) -> &str {
        &self.text_lower
    }

    pub fn finish(mut self) -> Self {
        if self.text.is_none() {
            let joined: Vec<&str> = self.raw.iter().filter_map(|v| v.as_deref()).collect();
            self.set_text(joined.join(" "));
        }
        self
    }

    pub fn fields(&self) -> Vec<(&'static str, &str)> {
        self.source
            .fields()
            .iter()
            .zip(self.raw.iter())
            .filter_map(|(def, value)| value.as_deref().map(|v| (def.name, v)))
            .collect()
    }
}
