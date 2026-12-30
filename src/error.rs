use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("authentication error: {0}")]
    Auth(String),

    #[error("device answered HTTP {status}: {message}")]
    Api { status: u16, message: String },

    /// HTTP 200 whose body is `Error`, or a write that was not answered `OK`.
    #[error("device refused the request: {0}")]
    Refused(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// The URL is stripped before this is built: query strings of
    /// `userManager.cgi` carry passwords.
    #[error("connection failed: {0}")]
    Http(reqwest::Error),
}

impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        Error::Http(e.without_url())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub mod exit_code {
    pub const RUNTIME_ERROR: i32 = 1;
    pub const NOT_FOUND: i32 = 2;
    pub const CONFIG_ERROR: i32 = 3;
    pub const AUTH_ERROR: i32 = 4;
    pub const INPUT_ERROR: i32 = 5;
}

pub fn exit_code_for_error(err: &anyhow::Error) -> i32 {
    match err.downcast_ref::<Error>() {
        Some(Error::Config(_)) => exit_code::CONFIG_ERROR,
        Some(Error::Auth(_)) => exit_code::AUTH_ERROR,
        Some(Error::NotFound(_)) => exit_code::NOT_FOUND,
        Some(Error::InvalidInput(_)) => exit_code::INPUT_ERROR,
        _ => exit_code::RUNTIME_ERROR,
    }
}
