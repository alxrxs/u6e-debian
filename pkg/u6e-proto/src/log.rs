//! What a long-running process says in its log of a failure that goes on:
//! one line, and another only when the failure changes or comes back.

/// The failures of one thing.
#[derive(Debug)]
pub struct Failures {
    what: String,
    last: Option<String>,
}

impl Failures {
    /// `what` starts each line: the program, and what of it fails.
    pub fn new(what: impl Into<String>) -> Self {
        Failures {
            what: what.into(),
            last: None,
        }
    }

    /// Logs `failure` unless it is the last one still; `None` is a success.
    pub fn note(&mut self, failure: Option<String>) {
        if let Some(e) = failure.as_ref().filter(|e| self.last.as_ref() != Some(e)) {
            eprintln!("{}: {e}", self.what);
        }
        self.last = failure;
    }

    /// The failure that goes on, if one does.
    pub fn last(&self) -> Option<&str> {
        self.last.as_deref()
    }
}
