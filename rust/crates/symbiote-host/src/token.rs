use sha2::{Digest, Sha256};

pub const NODE_TOKEN_PREFIX: &str = "sym_node_";

pub fn hash_node_token(token: &str) -> String {
    hex::encode(Sha256::digest(format!("symbiote-node:{}", token.trim()).as_bytes()))
}

pub fn node_token_matches(token: &str, stored_hash: &str) -> bool {
    let computed = hash_node_token(token);
    if computed.len() != stored_hash.len() {
        return false;
    }
    computed.bytes().zip(stored_hash.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

pub fn valid_node_token(token: &str) -> bool {
    let token = token.trim();
    token.starts_with(NODE_TOKEN_PREFIX) && token.len() >= NODE_TOKEN_PREFIX.len() + 32 && token.len() <= 128 && token.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn node_token_from_hex(random_hex: &str) -> String {
    format!("{NODE_TOKEN_PREFIX}{random_hex}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_matches_node_tokens() {
        let token = node_token_from_hex("0123456789abcdef0123456789abcdef0123456789abcdef");
        assert!(valid_node_token(&token));
        let hash = hash_node_token(&token);
        assert_eq!(hash.len(), 64);
        assert!(!hash.contains(&token));
        assert_ne!(hash, hex::encode(Sha256::digest(token.as_bytes())));
        assert!(node_token_matches(&token, &hash));
        assert!(node_token_matches(&format!(" {token}\n"), &hash));
        assert!(!node_token_matches(&format!("{token}x"), &hash));
        assert!(!node_token_matches(&token, "short"));
        assert!(!valid_node_token("sym_node_short"));
        assert!(!valid_node_token("bearer 0123456789abcdef0123456789abcdef0123456789"));
    }
}
