use thiserror::Error;

#[derive(Debug, Error)]
pub enum ShadeError {
    #[error("virtax API error: {0}")]
    Virtax(String),

    #[error("quarantine safety check failed: {0}")]
    QuarantineSafety(String),

    #[error("telemetry error: {0}")]
    Telemetry(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("classifier error: {0}")]
    Classifier(String),

    #[error("resource not found: {0}")]
    NotFound(String),

    #[error("guardrail limit reached: {0}")]
    Guardrail(String),

    #[error("invalid configuration or input: {0}")]
    InvalidInput(String),

    #[error("timeout during operation: {0}")]
    Timeout(String),
}

pub type Result<T> = std::result::Result<T, ShadeError>;
