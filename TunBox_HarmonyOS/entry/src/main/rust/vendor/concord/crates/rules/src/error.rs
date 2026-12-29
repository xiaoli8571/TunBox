use concord_common::budget::BudgetExceeded;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    #[error("{0}")]
    Message(String),
    #[error("{0}")]
    Budget(
        #[source]
        #[from]
        BudgetExceeded,
    ),
}

impl FormatError {
    pub fn new(message: impl Into<String>) -> Self {
        FormatError::Message(message.into())
    }
}
