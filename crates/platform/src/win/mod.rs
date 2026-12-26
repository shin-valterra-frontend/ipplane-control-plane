//! Windows backend. `unsafe` is confined to this module and every block carries `// SAFETY:`.
pub mod conflict;
pub mod filters;
pub mod wfp;
