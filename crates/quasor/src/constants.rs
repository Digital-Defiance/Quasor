pub const DOMAIN_ENCRYPT: &[u8] = b"ENCR";
pub const DOMAIN_AUTH: &[u8] = b"AUTH";
pub const DOMAIN_REKEY: &[u8] = b"RKEY";
pub const DOMAIN_INIT: &[u8] = b"INIT";

// Add missing size constants
pub const MASTER_KEY_SIZE: usize = 32;
pub const TAG_SIZE: usize = 32;
