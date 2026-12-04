use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("failed to access file '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to memory-map file '{path}': {source}")]
    MemoryMap {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("target path '{0}' is not a regular file")]
    NotRegularFile(PathBuf),

    #[error("SIMD pattern engine initialization failed: {0}")]
    PatternEngine(String),
}

pub type Result<T> = std::result::Result<T, EngineError>;
