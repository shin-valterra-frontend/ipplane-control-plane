#![warn(clippy::missing_errors_doc)]
//! `ipplane-platform`: OS backend trait. `unsafe` is only permitted under `win/` with `// SAFETY:`.

pub mod win;
