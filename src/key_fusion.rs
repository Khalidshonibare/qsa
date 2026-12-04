/// BLAKE3-based fusion of two independently supplied secret inputs.
///
/// This module is a primitive for future protocol integration. It is not currently
/// used by QSAF: the project has no implemented quantum/L1 key source. Callers must
/// provide secret, independently generated inputs and must not treat a public or
/// low-entropy value as a key.
use zeroize::Zeroizing;

const FUSION_CONTEXT: &str = "qsa key fusion v1";
const FUSION_DOMAIN: &[u8] = b"QSA key fusion v1\0";

/// Combines two non-empty secret inputs into a 32-byte key using BLAKE3's
/// context-keyed derivation mode. Input labels and lengths are encoded to avoid
/// ambiguity between component boundaries and ordering.
///
/// The result is held in zeroizing memory. This does not establish that either
/// input has sufficient entropy, nor does it provide a quantum-derived secret.
pub fn fuse_keys(layer1_secret: &[u8], layer2_secret: &[u8]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if layer1_secret.is_empty() || layer2_secret.is_empty() {
        return Err("both key-fusion inputs must be non-empty secret material");
    }

    let mut input = Zeroizing::new(Vec::new());
    input.extend_from_slice(FUSION_DOMAIN);
    append_component(&mut input, b"layer-1", layer1_secret)?;
    append_component(&mut input, b"layer-2", layer2_secret)?;

    Ok(Zeroizing::new(blake3::derive_key(FUSION_CONTEXT, &input)))
}

fn append_component(output: &mut Vec<u8>, label: &[u8], secret: &[u8]) -> Result<(), &'static str> {
    let label_len = u32::try_from(label.len()).map_err(|_| "key-fusion component label is too long")?;
    let secret_len = u64::try_from(secret.len()).map_err(|_| "key-fusion component is too long")?;
    output.extend_from_slice(&label_len.to_be_bytes());
    output.extend_from_slice(label);
    output.extend_from_slice(&secret_len.to_be_bytes());
    output.extend_from_slice(secret);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::fuse_keys;

    #[test]
    fn same_inputs_produce_same_fused_key() {
        let first = fuse_keys(b"layer one secret material", b"layer two secret material").unwrap();
        let second = fuse_keys(b"layer one secret material", b"layer two secret material").unwrap();
        assert_eq!(&*first, &*second);
        assert_eq!(first.len(), 32);
    }

    #[test]
    fn component_order_and_values_are_bound() {
        let baseline = fuse_keys(b"first component", b"second component").unwrap();
        let swapped = fuse_keys(b"second component", b"first component").unwrap();
        let changed = fuse_keys(b"different component", b"second component").unwrap();
        assert_ne!(&*baseline, &*swapped);
        assert_ne!(&*baseline, &*changed);
    }

    #[test]
    fn rejects_empty_components() {
        assert!(fuse_keys(b"", b"second").is_err());
        assert!(fuse_keys(b"first", b"").is_err());
    }
}
